"""Tests of tools\\card_ik.py. Without network, Tor and key storage."""

import io
import os
import tempfile
import unittest

import card_ik            # adds crypto\v2 to sys.path
import card
import derive

_MNEMONIC = ("abandon abandon abandon abandon abandon abandon abandon abandon "
             "abandon abandon abandon about")
_KEYS = derive.derive_from_master_seed(derive.mnemonic_to_master_seed(_MNEMONIC))
ONION_PUB = _KEYS.onion_public
IK_PUB = _KEYS.ik_public
CARD = card.encode_card(ONION_PUB, IK_PUB)
IK_HEX = IK_PUB.hex()
FIXED_ERRORS = (card_ik._ERR_CARD + "\n", card_ik._ERR_ARGS + "\n")


def _run(argv):
    out, err = io.StringIO(), io.StringIO()
    code = card_ik.main(argv, out=out, err=err)
    return code, out.getvalue(), err.getvalue()


class CardIkTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)

    def _file(self, data: bytes) -> str:
        path = os.path.join(self._tmp.name, "card.txt")
        with open(path, "wb") as f:
            f.write(data)
        return path

    def _assert_fail(self, argv, secret=None):
        code, out, err = _run(argv)
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn(err, FIXED_ERRORS)
        if secret:
            self.assertNotIn(secret, err)
            self.assertNotIn(secret, out)
        return err

    def test_1_card_argument(self):
        code, out, err = _run([CARD])
        self.assertEqual(code, 0)
        self.assertEqual(out, IK_HEX + "\n")
        self.assertEqual(err, "")

    def test_2_file_with_whitespace(self):
        path = self._file(("\r\n  " + CARD + " \t\r\n\n").encode("utf-8"))
        code, out, err = _run(["--file", path])
        self.assertEqual(code, 0)
        self.assertEqual(out, IK_HEX + "\n")
        self.assertEqual(err, "")

    def test_3_corrupted_last_char(self):
        last = CARD[-1]
        repl = "A" if last != "A" else "B"
        bad = CARD[:-1] + repl
        self._assert_fail([bad], bad)

    def test_4_truncated(self):
        self._assert_fail([CARD[:-10]], CARD[:-10])

    def test_5_no_argument(self):
        self._assert_fail([])

    def test_6_card_and_file(self):
        path = self._file(CARD.encode("utf-8"))
        self._assert_fail([CARD, "--file", path], CARD)

    def test_7_missing_file(self):
        path = os.path.join(self._tmp.name, "net-takogo.txt")
        err = self._assert_fail(["--file", path])
        self.assertNotIn(path, err)

    def test_8_unknown_option_with_card_text(self):
        self._assert_fail(["--zzz=" + CARD], CARD)
        self._assert_fail(["--zzz", CARD], CARD)

    def test_9_output_only_hex(self):
        code, out, err = _run([CARD])
        self.assertEqual(code, 0)
        self.assertTrue(out.endswith("\n"))
        body = out[:-1]
        self.assertEqual(len(body), 64)
        self.assertEqual(body, body.lower())
        self.assertTrue(all(c in "0123456789abcdef" for c in body))
        self.assertNotIn(" ", out)
        self.assertNotIn("onion", out.lower())
        self.assertNotIn("myrtana", out.lower())
        self.assertNotIn(card.onion_address_from_pubkey(ONION_PUB), out)
        self.assertNotIn(ONION_PUB.hex(), out)
        self.assertEqual(err, "")

    def test_10_help(self):
        out, err = io.StringIO(), io.StringIO()
        code = card_ik.main(["--help"], out=out, err=err)
        self.assertEqual(code, 0)

    def test_11_bom_file_is_accepted(self):
        # card_ik.py removes the BOM at the start of the file; a card with a BOM gives
        # exit 0 and the same 64 hex as without a BOM.
        path = self._file(b"\xef\xbb\xbf" + CARD.encode("utf-8"))
        code, out, err = _run(["--file", path])
        self.assertEqual(code, 0)
        self.assertEqual(out, IK_HEX + "\n")


if __name__ == "__main__":
    unittest.main()
