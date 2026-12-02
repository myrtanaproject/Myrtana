""" non-Tor tests (version parsing), moved from nettest_b2_99.

VersionParsingTests needs no tor process and
belongs to the full suite. TorProcessTests stays in nettest_b2_99.
Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_b2_99_local -v
"""

import unittest

import tor_control as tc


class VersionParsingTests(unittest.TestCase):
    """Without a tor process."""

    def test_parse_version(self):
        self.assertEqual(
            tc.parse_version("Tor version 0.4.9.16 (git-c51547ca15ea6659).\n"), (0, 4, 9, 16)
        )

    def test_minimum_check(self):
        self.assertFalse(tc.version_ok((0, 4, 9, 15)))
        self.assertTrue(tc.version_ok((0, 4, 9, 16)))
        self.assertTrue(tc.version_ok((0, 4, 9, 17)))

    def test_unrecognized_version_refused(self):
        with self.assertRaises(tc.TorError):
            tc.parse_version("something else")


if __name__ == "__main__":
    unittest.main()
