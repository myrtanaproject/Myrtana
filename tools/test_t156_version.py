"""Tests: the About tab shows the release version 1.0."""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "crypto", "v2"))

import ui_about as A  # noqa: E402


class VersionTest(unittest.TestCase):
    def test_app_version_is_1_0(self):
        self.assertEqual(A.APP_VERSION, "1.0")

    def test_about_lines_show_version_1_0(self):
        lines = A.about_lines()
        self.assertIn("Version 1.0", lines)
        self.assertNotIn("Version dev", lines)


if __name__ == "__main__":
    unittest.main()
