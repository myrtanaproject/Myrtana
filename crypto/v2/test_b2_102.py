""" (package B of stage 2): routing of incoming packets, Silent Drop, Pending Contacts buffer.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_b2_102 -v

Specification: docs\\protocol-v2.md, items 1.10 and 13.2. Tests without network and without tor.exe.
Part A — without signatures (peek_type, PendingContacts, Router with fakes);
part B — with real Ed25519 signatures for REQ_CONTACT (0x04).
Integration tests with tor.exe — stage 2, acceptance, not here.
"""

import logging
import os
import re
import unittest

import ed25519_lib
import transport
import wire
import wire_verify
from transport import peek_type


def _ik(n: int) -> bytes:
    return bytes([n]) * 32


class _LogCapture(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.messages = []

    def emit(self, record):
        self.messages.append(record.getMessage())


class _LogMixin:
    def setUp(self):
        self._cap = _LogCapture()
        self._logger = logging.getLogger("myrtana.transport")
        self._old_level = self._logger.level
        self._logger.setLevel(logging.DEBUG)
        self._logger.addHandler(self._cap)

    def tearDown(self):
        self._logger.removeHandler(self._cap)
        self._logger.setLevel(self._old_level)


class PeekTypeTests(unittest.TestCase):
    def test_short(self):
        self.assertIsNone(peek_type(b""))
        self.assertIsNone(peek_type(bytes([wire.VER])))

    def test_wrong_version(self):
        self.assertIsNone(peek_type(bytes([wire.VER ^ 0xFF, 0x04, 0, 0])))

    def test_unknown_type(self):
        self.assertIsNone(peek_type(bytes([wire.VER, 0x06, 0, 0])))

    def test_known_types(self):
        self.assertEqual(peek_type(bytes([wire.VER, 0x04])), 0x04)
        self.assertEqual(peek_type(bytes([wire.VER, 0x14])), 0x14)


if __name__ == "__main__":
    unittest.main()
