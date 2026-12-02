"""Tests of the `ed25519_lib` wrapper (step 16): agreement with the oracle `ed25519_strict`.

Run from crypto\\v2 with the project's environment interpreter:
    .venv\\Scripts\\python -m unittest test_ed25519_lib -v

The Prechecks class tests do not call the library. The Library class tests require
a working `cryptography` >= 42; if it does not load, they are skipped with the
mark "BLOCKER" — this is not a success, but an unverified part.
"""

import hashlib
import json
import unittest
from unittest import mock

import ed25519_lib as lib
import ed25519_strict as ed
import gen_negative_vectors as gen
from test_ed25519_strict import RFC8032


def _oracle_reason(pub, msg, sig):
    try:
        ed.check_signature(pub, msg, sig)
    except ed.Ed25519Error as e:
        return e.reason
    return None


def _lib_reason(pub, msg, sig):
    try:
        lib.check_signature(pub, msg, sig)
    except lib.Ed25519Error as e:
        return e.reason
    return None


def _load_vectors():
    with open(gen.VECTORS_FILE, "r", encoding="ascii") as f:
        return json.load(f)


def _triple(v):
    return tuple(bytes.fromhex(v[k]) for k in ("public", "message", "signature"))


def _library_must_not_be_called():
    raise AssertionError("library called before the preliminary checks completed")


class Prechecks(unittest.TestCase):
    """Rejections before the library call. The library is not needed for these tests."""

    @classmethod
    def setUpClass(cls):
        cls.vectors = _load_vectors()

    def test_vector_count(self):
        self.assertEqual(len(self.vectors), 57)

    def test_negative_vectors_rejected_before_library_with_oracle_reason(self):
        with mock.patch.object(lib, "_load_library", _library_must_not_be_called):
            for v in self.vectors:
                with self.subTest(v["name"]):
                    pub, msg, sig = _triple(v)
                    with self.assertRaises(lib.Ed25519Error) as cm:
                        lib.check_signature(pub, msg, sig)
                    self.assertEqual(cm.exception.reason, v["reason"])
                    self.assertEqual(cm.exception.reason, _oracle_reason(pub, msg, sig))
                    self.assertFalse(lib.verify_strict(pub, msg, sig))
                    with self.assertRaises(lib.Ed25519Error):
                        lib.precheck(pub, sig)

    def test_bad_lengths(self):
        _, _, pk, msg, sig = RFC8032[0]
        pk, msg, sig = bytes.fromhex(pk), bytes.fromhex(msg), bytes.fromhex(sig)
        with mock.patch.object(lib, "_load_library", _library_must_not_be_called):
            for p, s in ((pk[:31], sig), (pk + b"\x00", sig), (pk, sig[:63]), (pk, sig + b"\x00"), (b"", b"")):
                with self.assertRaises(lib.Ed25519Error) as cm:
                    lib.check_signature(p, msg, s)
                self.assertEqual(cm.exception.reason, ed.R_BAD_LENGTH)
                self.assertEqual(_oracle_reason(p, msg, s), ed.R_BAD_LENGTH)

    def test_S_equal_L_rejected_before_library(self):
        _, _, pk, msg, sig = RFC8032[0]
        pk, msg, sig = bytes.fromhex(pk), bytes.fromhex(msg), bytes.fromhex(sig)
        with mock.patch.object(lib, "_load_library", _library_must_not_be_called):
            for s in (ed.L, ed.L + 1, 2**256 - 1):
                with self.assertRaises(lib.Ed25519Error) as cm:
                    lib.check_signature(pk, msg, sig[:32] + s.to_bytes(32, "little"))
                self.assertEqual(cm.exception.reason, ed.R_S_RANGE)

    def test_precheck_passes_valid_rfc_inputs(self):
        for name, _, pk, _, sig in RFC8032:
            with self.subTest(name):
                lib.precheck(bytes.fromhex(pk), bytes.fromhex(sig))
                lib.check_public_key(bytes.fromhex(pk))

    def test_same_error_type_as_oracle(self):
        self.assertIs(lib.Ed25519Error, ed.Ed25519Error)

    def test_library_failure_is_not_acceptance(self):
        """The library does not load: an environment exception, the signature is not accepted,
        there is no fallback to the oracle."""
        _, _, pk, msg, sig = RFC8032[0]
        pk, msg, sig = bytes.fromhex(pk), bytes.fromhex(msg), bytes.fromhex(sig)

        def broken():
            raise lib.Ed25519LibraryUnavailable("test")

        with mock.patch.object(lib, "_load_library", broken):
            with self.assertRaises(lib.Ed25519LibraryUnavailable):
                lib.check_signature(pk, msg, sig)
            with self.assertRaises(lib.Ed25519LibraryUnavailable):
                lib.verify_strict(pk, msg, sig)
        self.assertFalse(issubclass(lib.Ed25519LibraryUnavailable, lib.Ed25519Error))


class Library(unittest.TestCase):
    """Cross-check of the wrapper (with the library) and the oracle."""

    def setUp(self):
        try:
            lib._load_library()
        except lib.Ed25519LibraryUnavailable as e:
            self.fail(f"BLOCKER: cryptography library does not load ({e}); not verified")

    def _agree(self, pub, msg, sig):
        want = _oracle_reason(pub, msg, sig)
        self.assertEqual(_lib_reason(pub, msg, sig), want)
        self.assertEqual(lib.verify_strict(pub, msg, sig), want is None)
        return want

    def test_library_version(self):
        # Minimum-version check (not an exact pin): cryptography >= 42 has the
        # Ed25519 functions the wrapper needs; the approved pin lives in requirements.txt.
        def _vt(v):
            return tuple(int(x) for x in v.split(".")[:2])
        installed = lib.library_version()
        self.assertGreaterEqual(
            _vt(installed), (42, 0),
            "cryptography %s is older than the required minimum 42.0" % installed)
        self.assertGreaterEqual(
            _vt(lib.LIBRARY_VERSION), (42, 0),
            "LIBRARY_VERSION %s is older than the required minimum 42.0" % lib.LIBRARY_VERSION)

    def test_rfc8032_accepted(self):
        for name, _, pk, msg, sig in RFC8032:
            with self.subTest(name):
                pub, m, s = bytes.fromhex(pk), bytes.fromhex(msg), bytes.fromhex(sig)
                lib.check_signature(pub, m, s)
                self.assertTrue(lib.verify_strict(pub, m, s))
                self.assertIsNone(self._agree(pub, m, s))

    def test_negative_vectors_agree_with_oracle(self):
        for v in _load_vectors():
            with self.subTest(v["name"]):
                self.assertEqual(self._agree(*_triple(v)), v["reason"])

    def test_bare_library_rejects_S_not_less_than_L(self):
        """The library itself must reject a non-canonical S."""
        chosen = [v for v in _load_vectors() if v["class"] == "S_range"]
        self.assertGreaterEqual(len(chosen), 6)
        for v in chosen:
            with self.subTest(v["name"]):
                self.assertFalse(lib.library_verify_raw(*_triple(v)))

    def test_wrong_message_key_and_bitflips_agree(self):
        for name, _, pk, msg, sig in RFC8032:
            pub, m, s = bytes.fromhex(pk), bytes.fromhex(msg), bytes.fromhex(sig)
            self.assertEqual(self._agree(pub, m + b"\x00", s), ed.R_BAD_SIGNATURE)
            for i in range(64):
                for bit in (0x01, 0x80):
                    bad = bytearray(s)
                    bad[i] ^= bit
                    with self.subTest(name=name, sig_byte=i, bit=bit):
                        self.assertIsNotNone(self._agree(pub, m, bytes(bad)))
            for i in range(32):
                for bit in (0x01, 0x80):
                    bad = bytearray(pub)
                    bad[i] ^= bit
                    with self.subTest(name=name, key_byte=i, bit=bit):
                        self.assertIsNotNone(self._agree(bytes(bad), m, s))

    def test_S_boundary_agrees(self):
        _, _, pk, msg, sig = RFC8032[0]
        pk, msg, sig = bytes.fromhex(pk), bytes.fromhex(msg), bytes.fromhex(sig)
        for s, reason in ((0, ed.R_BAD_SIGNATURE), (ed.L - 1, ed.R_BAD_SIGNATURE),
                          (ed.L, ed.R_S_RANGE), (ed.L + 1, ed.R_S_RANGE)):
            with self.subTest(s):
                self.assertEqual(self._agree(pk, msg, sig[:32] + s.to_bytes(32, "little")), reason)

    def test_oracle_signatures_accepted_and_cross_key_rejected(self):
        """A deterministic set: the library accepts the oracle's signatures; a foreign
        key and a modified message are rejected the same way."""
        prev_pub = bytes.fromhex(RFC8032[0][2])
        for i in range(32):
            seed = hashlib.sha256(b"myrtana-lib-differential-%d" % i).digest()
            msg = hashlib.sha512(seed).digest()[: i * 3]
            pub, sig = ed.public_from_seed(seed), ed.sign(seed, msg)
            with self.subTest(i):
                self.assertIsNone(self._agree(pub, msg, sig))
                self.assertEqual(self._agree(pub, msg + b"x", sig), ed.R_BAD_SIGNATURE)
                self.assertEqual(self._agree(prev_pub, msg, sig), ed.R_BAD_SIGNATURE)
            prev_pub = pub

    def test_mixed_order_key_not_rejected(self):
        """Item 1.7: a mixed-order key (A + T, T of order 8) is not rejected
        by the precheck; the wrapper's result matches the oracle."""
        seed = hashlib.sha256(b"myrtana-lib-mixed-order").digest()
        a_pt = ed.decode_point(ed.public_from_seed(seed))
        torsion = ed.decode_point(bytes.fromhex(
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"))
        mixed = ed.encode_point(ed._add(a_pt, torsion))
        sig = ed.sign(seed, b"m")
        lib.precheck(mixed, sig)
        self._agree(mixed, b"m", sig)


class NegativeZero(unittest.TestCase):
    """"Negative zero": x = 0 with the sign bit 1 (y = 1 and y = P − 1, byte 0x80).
    Step 43, item 1: rejection for A and R — in the oracle, in the wrapper (precheck and
    check_signature) and in the wire_verify path. Positive vectors do not change."""

    SEED = bytes([7]) * 32
    MSG = b"negative zero"

    @classmethod
    def setUpClass(cls):
        cls.pub = ed.public_from_seed(cls.SEED)
        cls.sig = ed.sign(cls.SEED, cls.MSG)
        cls.minus_zero = [(y | (1 << 255)).to_bytes(32, "little") for y in (1, ed.P - 1)]

    def _reason(self, fn):
        with self.assertRaises(ed.Ed25519Error) as cm:
            fn()
        return cm.exception.reason

    def test_oracle_rejects_minus_zero_as_key(self):
        for enc in self.minus_zero:
            self.assertEqual(self._reason(lambda: ed.check_public_key(enc)), ed.R_A_NONCANONICAL)

    def test_oracle_rejects_minus_zero_as_A_and_R_in_signature(self):
        for enc in self.minus_zero:
            with self.subTest(enc=enc.hex()):
                self.assertEqual(self._reason(lambda: ed.check_signature(enc, self.MSG, self.sig)),
                                 ed.R_A_NONCANONICAL)
                r_bad = enc + self.sig[32:]
                self.assertEqual(self._reason(lambda: ed.check_signature(self.pub, self.MSG, r_bad)),
                                 ed.R_R_NONCANONICAL)

    def test_library_wrapper_rejects_minus_zero_before_library(self):
        for enc in self.minus_zero:
            with self.subTest(enc=enc.hex()):
                with mock.patch.object(lib, "_load_library", side_effect=AssertionError("called")):
                    self.assertEqual(self._reason(lambda: lib.check_public_key(enc)),
                                     ed.R_A_NONCANONICAL)
                    self.assertEqual(self._reason(lambda: lib.check_signature(enc, self.MSG, self.sig)),
                                     ed.R_A_NONCANONICAL)
                    r_bad = enc + self.sig[32:]
                    self.assertEqual(self._reason(lambda: lib.check_signature(self.pub, self.MSG, r_bad)),
                                     ed.R_R_NONCANONICAL)

    def test_wire_verify_path_rejects_minus_zero(self):
        import wire_verify as wv
        for enc in self.minus_zero:
            with self.subTest(enc=enc.hex()):
                with self.assertRaises(wv.SignatureError) as cm:
                    wv._check(enc, self.MSG, self.sig)                     # signer = A
                self.assertEqual(cm.exception.reason, ed.R_A_NONCANONICAL)
                with self.assertRaises(wv.SignatureError) as cm:
                    wv._check(self.pub, self.MSG, enc + self.sig[32:])     # R
                self.assertEqual(cm.exception.reason, ed.R_R_NONCANONICAL)

    def test_positive_vector_still_accepted(self):
        lib.check_signature(self.pub, self.MSG, self.sig)
        self.assertTrue(ed.verify_strict(self.pub, self.MSG, self.sig))


if __name__ == "__main__":
    unittest.main()
