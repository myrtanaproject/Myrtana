"""Non-Tor test from package E integration, moved from nettest_b2_pkgE_integration.

FreshSeedsTests runs without Tor and belongs to the
full suite. fresh_master_seeds stays in nettest_b2_pkgE_integration with the Tor classes.
Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_b2_pkgE_local -v
"""

import unittest

# Helper only (no TestCase is imported, so discovery does not pick up Tor tests).
from nettest_b2_pkgE_integration import fresh_master_seeds


class FreshSeedsTests(unittest.TestCase):
    """Without Tor: the run seeds are fresh on each call."""

    def test_fresh_master_seeds(self):
        a1, b1 = fresh_master_seeds()
        a2, b2 = fresh_master_seeds()
        self.assertNotEqual(a1, a2)
        self.assertNotEqual(b1, b2)
        self.assertNotEqual(a1, b1)
        self.assertEqual((len(a1), len(b1)), (64, 64))


if __name__ == "__main__":
    unittest.main()
