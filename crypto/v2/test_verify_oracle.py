"""Agreement of the production signature verification path with the reference (step 31).

Production path: wire_verify -> ed25519_lib.check_signature (strict checks, then the
library `cryptography`). Reference: ed25519_strict.check_signature. For 57
negative vectors (ed25519_negative_vectors.json) and positive RFC 8032 vectors,
acceptance/rejection and the reason code are compared.

Run from crypto\\v2 with the project's environment interpreter:
    .venv\\Scripts\\python -m unittest test_verify_oracle -v

If `cryptography` does not load, the tests that need it are skipped with the
mark "BLOCKER" — this is not a success, but an unverified part.
"""

import ast
import json
import unittest
from unittest import mock

import ed25519_lib as lib
import ed25519_strict as ed
import gen_negative_vectors as gen
import wire
import wire_verify as wv
from test_ed25519_strict import RFC8032

NONCE = bytes(range(32))
TS = 1794700000
IK_TO = bytes(range(64, 96))   # the recipient IK_B of the test REQ_BUNDLE packets (M1)


def _oracle(pub, msg, sig):
    """Reason code of the reference; None — the signature is accepted."""
    try:
        ed.check_signature(pub, msg, sig)
    except ed.Ed25519Error as e:
        return e.reason
    return None


def _lib(pub, msg, sig):
    try:
        lib.check_signature(pub, msg, sig)
    except lib.Ed25519Error as e:
        return e.reason
    return None


def _wire(pub, msg, sig):
    """Internal check of wire_verify: SignatureError.reason or None."""
    try:
        wv._check(pub, msg, sig)
    except wv.SignatureError as e:
        return e.reason
    return None


def _negative():
    with open(gen.VECTORS_FILE, "r", encoding="ascii") as f:
        vectors = json.load(f)
    return [(v["name"], v["reason"]) + tuple(bytes.fromhex(v[k]) for k in ("public", "message", "signature"))
            for v in vectors]


def _positive():
    return [(name,) + tuple(bytes.fromhex(x) for x in (pk, msg, sig)) for name, _, pk, msg, sig in RFC8032]


def _require_library(test):
    try:
        lib._load_library()
    except lib.Ed25519LibraryUnavailable as e:
        test.fail(f"BLOCKER: cryptography library does not load ({e}); not verified")


class Wiring(unittest.TestCase):
    """wire_verify is connected to ed25519_lib, not to the reference."""

    def test_wire_verify_does_not_import_oracle(self):
        with open(wv.__file__, "r", encoding="utf-8") as f:
            tree = ast.parse(f.read())
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(a.name for a in node.names)
            elif isinstance(node, ast.ImportFrom):
                imported.add(node.module)
        self.assertNotIn("ed25519_strict", imported)
        self.assertIn("ed25519_lib", imported)
        self.assertIs(wv.ed25519_lib, lib)
        self.assertFalse(hasattr(wv, "ed"))

    def test_wire_verify_calls_library_wrapper(self):
        name, pub, msg, sig = _positive()[0]
        calls = []

        def spy(*args):
            calls.append(args)

        with mock.patch.object(lib, "check_signature", spy):
            wv._check(pub, msg, sig)
        self.assertEqual(calls, [(pub, msg, sig)])

    def test_oracle_is_not_called_for_the_verdict(self):
        """The verdict is not taken from the reference: its check_signature, verify_strict and the hash
        of the signature equation (_hram) are not called on the production path."""
        _require_library(self)

        def forbidden(*args):
            raise AssertionError("reference called on the production path")

        name, pub, msg, sig = _positive()[0]
        with mock.patch.object(ed, "check_signature", forbidden), \
                mock.patch.object(ed, "verify_strict", forbidden), \
                mock.patch.object(ed, "_hram", forbidden):
            wv._check(pub, msg, sig)
            with self.assertRaises(wv.SignatureError) as cm:
                wv._check(pub, msg + b"\x00", sig)
        self.assertEqual(cm.exception.reason, ed.R_BAD_SIGNATURE)

    def test_library_unavailable_is_not_acceptance(self):
        """The library does not load: an environment failure, the package is not accepted, we do not switch to the reference."""
        def broken():
            raise lib.Ed25519LibraryUnavailable("test")

        name, pub, msg, sig = _positive()[0]
        with mock.patch.object(lib, "_load_library", broken):
            with self.assertRaises(lib.Ed25519LibraryUnavailable):
                wv._check(pub, msg, sig)
        self.assertFalse(issubclass(lib.Ed25519LibraryUnavailable, wv.SignatureError))


class NegativeVectors(unittest.TestCase):
    """57 negative vectors: rejection with the same code as the reference."""

    @classmethod
    def setUpClass(cls):
        cls.vectors = _negative()

    def test_count(self):
        self.assertEqual(len(self.vectors), 57)

    def test_lib_path_agrees_with_oracle(self):
        _require_library(self)
        for name, reason, pub, msg, sig in self.vectors:
            with self.subTest(name):
                want = _oracle(pub, msg, sig)
                self.assertIsNotNone(want)
                self.assertEqual(want, reason)
                self.assertEqual(_lib(pub, msg, sig), want)
                self.assertEqual(_wire(pub, msg, sig), want)
                self.assertFalse(lib.verify_strict(pub, msg, sig))

    def test_packet_level_agrees_with_oracle(self):
        """The key and signature of a vector in a REQ_BUNDLE packet: verify_req_bundle gives
        the same verdict as the reference on the signed data of this packet."""
        _require_library(self)
        checked = 0
        for name, reason, pub, msg, sig in self.vectors:
            if len(pub) != wire.IK_LEN or len(sig) != 64:
                continue  # such a vector is rejected by packet parsing; the signature is never reached
            with self.subTest(name):
                pkt = wire.build_req_bundle(pub, IK_TO, TS, NONCE, 0, sig)
                want = _oracle(pub, wire.signed_req_bundle(pub, IK_TO, TS, NONCE, 0), sig)
                self.assertIsNotNone(want)
                with self.assertRaises(wv.SignatureError) as cm:
                    wv.verify_req_bundle(pkt, IK_TO)
                self.assertEqual(cm.exception.reason, want)
                checked += 1
        self.assertGreater(checked, 0)


class PositiveVectors(unittest.TestCase):
    """RFC 8032: acceptance by both paths; tampering — the same rejection."""

    def setUp(self):
        _require_library(self)

    def test_accepted_by_both(self):
        vectors = _positive()
        self.assertGreaterEqual(len(vectors), 4)
        for name, pub, msg, sig in vectors:
            with self.subTest(name):
                self.assertIsNone(_oracle(pub, msg, sig))
                self.assertIsNone(_lib(pub, msg, sig))
                self.assertIsNone(_wire(pub, msg, sig))
                self.assertTrue(lib.verify_strict(pub, msg, sig))

    def test_altered_message_rejected_by_both(self):
        for name, pub, msg, sig in _positive():
            with self.subTest(name):
                want = _oracle(pub, msg + b"\x00", sig)
                self.assertEqual(want, ed.R_BAD_SIGNATURE)
                self.assertEqual(_lib(pub, msg + b"\x00", sig), want)
                self.assertEqual(_wire(pub, msg + b"\x00", sig), want)

    def test_signed_packet_accepted_by_both(self):
        """A packet signed with the RFC 8032 key: wire_verify accepts, the reference agrees."""
        for name, seed, pk, _, _ in RFC8032:
            with self.subTest(name):
                seed, pub = bytes.fromhex(seed), bytes.fromhex(pk)
                signed = wire.signed_req_bundle(pub, IK_TO, TS, NONCE, 0)
                sig = ed.sign(seed, signed)
                self.assertIsNone(_oracle(pub, signed, sig))
                p = wv.verify_req_bundle(wire.build_req_bundle(pub, IK_TO, TS, NONCE, 0, sig), IK_TO)
                self.assertEqual(p.ik_a, pub)


if __name__ == "__main__":
    unittest.main()
