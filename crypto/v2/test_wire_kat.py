"""Known-answer tests (KAT) of the encoding of the packets, sections 3-8 of docs/protocol-v2.md.

Method (as in docs/vectors-init-stdlib.md):
  * the inputs are synthetic and deterministic: SHA-256 of the labels b"myrtana-kat116-<field>";
    ALL keys, nonces, identifiers below are TEST values, not real ones;
  * the independent encoder is written here on the standard library (struct, hashlib, concatenation)
    strictly from the text of the specification and does not call the builders of wire.py;
  * the expected packet is written as a hex literal; the Ed25519 signature is deterministic (RFC 8032),
    the library ed25519_lib is used only as a generator of the signature bytes
    (the signed bytes are assembled independently and are checked by a separate assertion);
  * for large packets (3731, 3732, 3749 bytes) the full hex is not inserted: the header,
    the signature (the last 64 bytes) and the SHA-256 of the whole packet are written as literals.
    The keys (the bundle) are built by the rule of the specification: 100 x (KEY_ID 4 BE || X25519 32).
"""
import hashlib
import struct
import unittest

import ed25519_lib
import wire

DOMAIN = b"MYRTANA-v2"


def _h(label: bytes) -> bytes:
    """A test value: SHA-256 of a label."""
    return hashlib.sha256(b"myrtana-kat116-" + label).digest()


# The test seeds of the signers (Alice, Bob) — derived from labels, not real keys.
SEED_A = _h(b"seed-A")
SEED_B = _h(b"seed-B")
IK_A = bytes.fromhex("283bd0506700e09fed207896e6ec02fd82c7411a7089b76159162d69cd592fd9")
IK_B = bytes.fromhex("c452434c4e60a4a528de10c9c1d07db4231a2f6eab24ec10182f7796fbcad938")
NONCE_A = _h(b"nonce_A")                 # 32 bytes
MSG_ID = _h(b"msg_id")[:16]
EPOCH_ID = _h(b"epoch_id")[:16]
CREATED_AT = 1700000000123               # the test time, ms


def _keys() -> bytes:
    """100 test records of the bundle: KEY_ID (4 BE, 0x01000000+i) || 32 bytes of SHA-256 of a label."""
    return b"".join(struct.pack(">I", 0x01000000 + i) + _h(b"k-%d" % i) for i in range(100))


def _sign(seed: bytes, msg: bytes) -> bytes:
    return ed25519_lib.sign(seed, msg)


# ---------------------------------------------------------------- independent encoders

def enc_envelope(ik_s, epoch_id, msg_index, msg_id, created_at, flags, payload, seed):
    """Section 3: the header 77 bytes, payload, sig(64) over DOMAIN||0x00||header||payload."""
    header = (b"\x02\x00" + ik_s + epoch_id + struct.pack(">H", msg_index) + msg_id
              + struct.pack(">Q", created_at) + bytes([flags]))
    tbs = DOMAIN + b"\x00" + header + payload
    return header, tbs, header + payload + _sign(seed, tbs)


def enc_req_bundle(ik_a, ik_b, created_at, nonce_a, flags, seed):
    """Section 4: the recipient IK_B follows IK_A in the packet and in the signed data (M1)."""
    body = ik_a + ik_b + struct.pack(">Q", created_at) + nonce_a + bytes([flags])
    tbs = DOMAIN + b"\x01" + body
    return tbs, b"\x02\x01" + body + _sign(seed, tbs)


def enc_res_bundle(ik_a, ik_b, nonce_a, flags, keys, seed):
    """Section 5: the signature includes IK_A; it is not in the packet."""
    tbs = DOMAIN + b"\x02" + ik_a + ik_b + nonce_a + bytes([flags, 100]) + keys
    return tbs, b"\x02\x02" + ik_b + nonce_a + bytes([flags, 100]) + keys + _sign(seed, tbs)


def enc_ack_bundle(ik_a, ik_b, msg_id, ack_kind, flags, block, seed):
    """Section 6: the bundle block (if present) = nonce_A(32) || count(1) || keys(3600)."""
    tbs = DOMAIN + b"\x03" + ik_a + ik_b + msg_id + bytes([ack_kind, flags]) + block
    return tbs, b"\x02\x03" + ik_b + msg_id + bytes([ack_kind, flags]) + block + _sign(seed, tbs)


def enc_req_contact(ik_a, created_at, nonce_a, seed):
    """Section 7."""
    body = struct.pack(">Q", created_at) + nonce_a
    tbs = DOMAIN + b"\x04" + ik_a + body
    return tbs, b"\x02\x04" + ik_a + body + _sign(seed, tbs)


def enc_res_contact(ik_a, ik_b, nonce_a, keys, seed):
    """Section 8: there are no flags."""
    tbs = DOMAIN + b"\x05" + ik_a + ik_b + nonce_a + bytes([100]) + keys
    return tbs, b"\x02\x05" + ik_b + nonce_a + bytes([100]) + keys + _sign(seed, tbs)


# ---------------------------------------------------------------- literals (obtained once)

KAT_REQ_BUNDLE = bytes.fromhex(
    "0201283bd0506700e09fed207896e6ec02fd82c7411a7089b76159162d69cd592fd9"
    "c452434c4e60a4a528de10c9c1d07db4231a2f6eab24ec10182f7796fbcad938"
    "0000018bcfe5687b"
    "6393dcf1353bf168b5314893651b0d97078af0cce02aa7923b340db0a43f9c1b"
    "01"
    "c41782fef8c390ccba09565d0c75090405f72f7b821814650a2091fe2cc2dc561be90dd96cb5d5fba352a2f334dcd481863d384cafe94b41a016d3325b98180b"
)

KAT_REQ_CONTACT = bytes.fromhex(
    "0204283bd0506700e09fed207896e6ec02fd82c7411a7089b76159162d69cd592fd9"
    "0000018bcfe5687b"
    "6393dcf1353bf168b5314893651b0d97078af0cce02aa7923b340db0a43f9c1b"
    "9e3938eff6d023a6982e9bcb112c80d396aa1b9d27e6e5e258857d024631685491e04e537effa5e8bcbb7dc10bc99201aa1cde582c298c668286dca277d40d08"
)

# IS_EPOCH_INIT = 1: payload = KEY_ID(4, 0x0A0B0C0D) || encap(32) || the test ciphertext(20) || MAC(16)
KAT_ENV_INIT = bytes.fromhex(
    "0200283bd0506700e09fed207896e6ec02fd82c7411a7089b76159162d69cd592fd9"
    "b2867f67d292fb53ed9f68d862fe53a2"
    "0001"
    "8eaed60e09afefe2d12ede277a0ffcaa"
    "0000018bcfe5687b"
    "01"
    "0a0b0c0d"
    "97496a5ab792a643cf93d164836c83f2fd6c8c2f8309a799098dbb2ec0c7c7db"
    "78b1961514b5e9b5f27dcd32ec033f31f6076f89"
    "7c17b35a648d5403a02048d701357b1c"
    "9588edaba377b54f780b07c46944955c5c45210aee9a7cbf53f20e87b4bfb72e2ab7a8ed02415310570de2aa1c62c0f7171f5fd3be0e29e34d8a7cd8fc7f530b"
)

# IS_EPOCH_INIT = 0: payload = ciphertext(20) || MAC(16), without KEY_ID and encap
KAT_ENV_PLAIN = bytes.fromhex(
    "0200283bd0506700e09fed207896e6ec02fd82c7411a7089b76159162d69cd592fd9"
    "b2867f67d292fb53ed9f68d862fe53a2"
    "0002"
    "8eaed60e09afefe2d12ede277a0ffcaa"
    "0000018bcfe5687b"
    "00"
    "78b1961514b5e9b5f27dcd32ec033f31f6076f89"
    "7c17b35a648d5403a02048d701357b1c"
    "7156257648a28a4dc8c06fa9ec534b2e2130900a0ff0c70939fe6e28a99dc8a14e4571f1c909bbbbc238bec41676a6606d1fa23dad83a9efb5530be19c1ab908"
)

KAT_ACK_NO_BLOCK = bytes.fromhex(
    "0203c452434c4e60a4a528de10c9c1d07db4231a2f6eab24ec10182f7796fbcad938"
    "8eaed60e09afefe2d12ede277a0ffcaa"
    "00" "00"
    "913786f2375d5320b582803e6b19e703bfb85ddb991115ca733c375e797c337ad12e35d8e85b7365ce06c6ba38009ea688e19d9dcc9a0649727593522f2ef708"
)

# Large packets: (the header, the signature, the SHA-256 of the whole packet)
KAT_RES_BUNDLE = (
    bytes.fromhex("0202c452434c4e60a4a528de10c9c1d07db4231a2f6eab24ec10182f7796fbcad938"
                  "6393dcf1353bf168b5314893651b0d97078af0cce02aa7923b340db0a43f9c1b" "0164"),
    bytes.fromhex("e7b60d9f390defe139822ac02da780eac524b88a9001109730d215570ef28225823908f31699880563fe3caae6c2f55a2b09de0a847c41636f5408d314734607"),
    "24768a9eeeee34e0b23c5d80c4818ffa015121b1cdc56f60db20903700148a15",
)
KAT_RES_CONTACT = (
    bytes.fromhex("0205c452434c4e60a4a528de10c9c1d07db4231a2f6eab24ec10182f7796fbcad938"
                  "6393dcf1353bf168b5314893651b0d97078af0cce02aa7923b340db0a43f9c1b" "64"),
    bytes.fromhex("d324f2e6a2bd7714ed0e890791260d11fc658e760aceaf48d602d35f5e05b94df6c0a438ba5fcb74f2b495b13f7b382114d11062aee2f7c876f5e034935afb05"),
    "e0535be33b037299e0ad4f2810466e11d8880de376db2acb570684ebcfb57287",
)
KAT_ACK_BLOCK = (
    bytes.fromhex("0203c452434c4e60a4a528de10c9c1d07db4231a2f6eab24ec10182f7796fbcad938"
                  "8eaed60e09afefe2d12ede277a0ffcaa" "0003"),
    bytes.fromhex("0c8811aad5b0e4815c2351bb3172a659a8f535f5b40c5b7c6acdc94acc44119a7665788b860d880c541747e681f31f9e2be1116c97f38976210b077a3abcba06"),
    "00cf010d7188da86edcb7b5d0854a8149d16bdca37743ca5a3226478b6e1c8c0",
)


class KatKeys(unittest.TestCase):
    def test_test_identity_keys(self):
        """The test IKs are derived from the test seeds (RFC 8032, deterministically)."""
        self.assertEqual(ed25519_lib.public_from_seed(SEED_A), IK_A)
        self.assertEqual(ed25519_lib.public_from_seed(SEED_B), IK_B)

    def test_keys_block_size(self):
        self.assertEqual(len(_keys()), 3600)
        self.assertEqual(len(_keys()), wire.KEYS_LEN)


class KatDataEnvelope(unittest.TestCase):
    PL_INIT = (struct.pack(">I", 0x0A0B0C0D) + _h(b"encap") + _h(b"ct")[:20] + _h(b"mac")[:16])
    PL_PLAIN = _h(b"ct")[:20] + _h(b"mac")[:16]

    def _check(self, kat, msg_index, flags, payload, key_id, encap, body):
        header, tbs, pkt = enc_envelope(IK_A, EPOCH_ID, msg_index, MSG_ID, CREATED_AT, flags, payload, SEED_A)
        # (4) the length: 77 + payload + 64 (section 2/3), the signed data 10 + 1 + 77 + payload
        self.assertEqual(len(header), 77)
        self.assertEqual(len(pkt), 77 + len(payload) + 64)
        self.assertEqual(len(tbs), 10 + 1 + 77 + len(payload))
        # (1) the independent encoder == the literal
        self.assertEqual(pkt, kat)
        # (2) the builders of wire.py
        self.assertEqual(wire.build_envelope_header(IK_A, EPOCH_ID, msg_index, MSG_ID, CREATED_AT, flags), header)
        self.assertEqual(wire.signed_envelope(header, payload), tbs)
        # (3) the parser of wire.py on the literal
        env = wire.parse_envelope(kat)
        self.assertEqual(env.ik_s, IK_A)
        self.assertEqual(env.epoch_id, EPOCH_ID)
        self.assertEqual(env.msg_index, msg_index)
        self.assertEqual(env.msg_id, MSG_ID)
        self.assertEqual(env.created_at, CREATED_AT)
        self.assertEqual(env.flags, flags)
        self.assertEqual(env.header, header)
        self.assertEqual(env.payload, payload)
        self.assertEqual(env.sig, kat[-64:])
        self.assertEqual(env.key_id, key_id)
        self.assertEqual(env.hpke_encap, encap)
        self.assertEqual(env.body, body)
        # the signature is checked by the library over independently assembled bytes
        self.assertTrue(ed25519_lib.verify_strict(IK_A, tbs, kat[-64:]))

    def test_epoch_init(self):
        p = self.PL_INIT
        self._check(KAT_ENV_INIT, 1, 0x01, p, 0x0A0B0C0D, p[4:36], p[36:])
        self.assertEqual(len(KAT_ENV_INIT), 213)

    def test_plain(self):
        p = self.PL_PLAIN
        self._check(KAT_ENV_PLAIN, 2, 0x00, p, None, None, p)
        self.assertEqual(len(KAT_ENV_PLAIN), 177)

    def test_min_lengths_from_spec(self):
        """Section 3: the minimum is 157 (IS_EPOCH_INIT=0) and 193 (IS_EPOCH_INIT=1)."""
        self.assertEqual(wire.ENVELOPE_MIN_LEN, 77 + 16 + 64)
        self.assertEqual(wire.ENVELOPE_MIN_LEN, 157)
        self.assertEqual(77 + wire.EPOCH_INIT_MIN_PAYLOAD + 64, 193)


class KatReqBundle(unittest.TestCase):
    def test_kat(self):
        tbs, pkt = enc_req_bundle(IK_A, IK_B, CREATED_AT, NONCE_A, 0x01, SEED_A)
        self.assertEqual(len(tbs), 116)
        self.assertEqual(len(pkt), 171)
        self.assertEqual(pkt, KAT_REQ_BUNDLE)
        sig = KAT_REQ_BUNDLE[107:]
        self.assertEqual(wire.signed_req_bundle(IK_A, IK_B, CREATED_AT, NONCE_A, 0x01), tbs)
        self.assertEqual(wire.build_req_bundle(IK_A, IK_B, CREATED_AT, NONCE_A, 0x01, sig), KAT_REQ_BUNDLE)
        r = wire.parse_req_bundle(KAT_REQ_BUNDLE)
        self.assertEqual((r.ik_a, r.ik_b, r.created_at, r.nonce_a, r.flags, r.sig),
                         (IK_A, IK_B, CREATED_AT, NONCE_A, 0x01, sig))
        self.assertEqual(wire.REQ_BUNDLE_LEN, 171)
        self.assertTrue(ed25519_lib.verify_strict(IK_A, tbs, sig))


class KatResBundle(unittest.TestCase):
    def test_kat(self):
        keys = _keys()
        tbs, pkt = enc_res_bundle(IK_A, IK_B, NONCE_A, 0x01, keys, SEED_B)
        head, sig, digest = KAT_RES_BUNDLE
        self.assertEqual(len(tbs), 3709)
        self.assertEqual(len(pkt), 3732)
        self.assertEqual(pkt[:68], head)
        self.assertEqual(pkt[68:-64], keys)
        self.assertEqual(pkt[-64:], sig)
        self.assertEqual(hashlib.sha256(pkt).hexdigest(), digest)
        self.assertEqual(wire.signed_res_bundle(IK_A, IK_B, NONCE_A, 0x01, keys), tbs)
        self.assertEqual(wire.build_res_bundle(IK_B, NONCE_A, 0x01, keys, sig), pkt)
        r = wire.parse_res_bundle(pkt)
        self.assertEqual((r.ik_b, r.nonce_a, r.flags, r.keys, r.sig), (IK_B, NONCE_A, 0x01, keys, sig))
        self.assertEqual(wire.RES_BUNDLE_LEN, 3732)
        self.assertTrue(ed25519_lib.verify_strict(IK_B, tbs, sig))


class KatAckBundle(unittest.TestCase):
    def test_no_block(self):
        tbs, pkt = enc_ack_bundle(IK_A, IK_B, MSG_ID, 0x00, 0x00, b"", SEED_B)
        self.assertEqual(len(pkt), 116)
        self.assertEqual(pkt, KAT_ACK_NO_BLOCK)
        sig = pkt[-64:]
        self.assertEqual(wire.signed_ack_bundle(IK_A, IK_B, MSG_ID, 0x00, 0x00, b""), tbs)
        self.assertEqual(wire.build_ack_bundle(IK_B, MSG_ID, 0x00, 0x00, b"", sig), pkt)
        a = wire.parse_ack_bundle(KAT_ACK_NO_BLOCK)
        self.assertEqual((a.ik_b, a.msg_id, a.ack_kind, a.flags, a.block, a.sig),
                         (IK_B, MSG_ID, 0x00, 0x00, b"", sig))
        self.assertEqual(wire.ACK_LEN_NO_BLOCK, 116)
        self.assertTrue(ed25519_lib.verify_strict(IK_B, tbs, sig))

    def test_with_block(self):
        keys = _keys()
        block = NONCE_A + bytes([100]) + keys
        self.assertEqual(len(block), 3633)
        tbs, pkt = enc_ack_bundle(IK_A, IK_B, MSG_ID, 0x00, 0x03, block, SEED_B)
        head, sig, digest = KAT_ACK_BLOCK
        self.assertEqual(len(pkt), 3749)
        self.assertEqual(pkt[:52], head)
        self.assertEqual(pkt[52:-64], block)
        self.assertEqual(pkt[-64:], sig)
        self.assertEqual(hashlib.sha256(pkt).hexdigest(), digest)
        self.assertEqual(wire.signed_ack_bundle(IK_A, IK_B, MSG_ID, 0x00, 0x03, block), tbs)
        self.assertEqual(wire.build_ack_bundle(IK_B, MSG_ID, 0x00, 0x03, block, sig), pkt)
        a = wire.parse_ack_bundle(pkt)
        self.assertEqual((a.ik_b, a.msg_id, a.ack_kind, a.flags, a.block, a.sig),
                         (IK_B, MSG_ID, 0x00, 0x03, block, sig))
        self.assertEqual(wire.ACK_LEN_WITH_BLOCK, 3749)
        self.assertTrue(ed25519_lib.verify_strict(IK_B, tbs, sig))

    def test_ack_kind_duplicate_byte(self):
        """ack_kind = 0x01 (DUPLICATE) is encoded by the byte at offset 50."""
        _, pkt = enc_ack_bundle(IK_A, IK_B, MSG_ID, 0x01, 0x00, b"", SEED_B)
        self.assertEqual(pkt[50], 0x01)
        self.assertEqual(wire.parse_ack_bundle(pkt).ack_kind, 0x01)


class KatReqContact(unittest.TestCase):
    def test_kat(self):
        tbs, pkt = enc_req_contact(IK_A, CREATED_AT, NONCE_A, SEED_A)
        self.assertEqual(len(tbs), 83)
        self.assertEqual(len(pkt), 138)
        self.assertEqual(pkt, KAT_REQ_CONTACT)
        sig = pkt[74:]
        self.assertEqual(wire.signed_req_contact(IK_A, CREATED_AT, NONCE_A), tbs)
        r = wire.parse_req_contact(KAT_REQ_CONTACT)
        self.assertEqual((r.ik_a, r.created_at, r.nonce_a, r.sig), (IK_A, CREATED_AT, NONCE_A, sig))
        self.assertEqual(wire.REQ_CONTACT_LEN, 138)
        self.assertTrue(ed25519_lib.verify_strict(IK_A, tbs, sig))
        # there is no builder in wire.py; signed_* and parse_* are checked


class KatResContact(unittest.TestCase):
    def test_kat(self):
        keys = _keys()
        tbs, pkt = enc_res_contact(IK_A, IK_B, NONCE_A, keys, SEED_B)
        head, sig, digest = KAT_RES_CONTACT
        self.assertEqual(len(tbs), 3708)
        self.assertEqual(len(pkt), 3731)
        self.assertEqual(pkt[:67], head)
        self.assertEqual(pkt[67:-64], keys)
        self.assertEqual(pkt[-64:], sig)
        self.assertEqual(hashlib.sha256(pkt).hexdigest(), digest)
        self.assertEqual(wire.signed_res_contact(IK_A, IK_B, NONCE_A, keys), tbs)
        r = wire.parse_res_contact(pkt)
        self.assertEqual((r.ik_b, r.nonce_a, r.keys, r.sig), (IK_B, NONCE_A, keys, sig))
        self.assertEqual(wire.RES_CONTACT_LEN, 3731)
        self.assertTrue(ed25519_lib.verify_strict(IK_B, tbs, sig))
        # there is no builder in wire.py; signed_* and parse_* are checked


if __name__ == "__main__":
    unittest.main()
