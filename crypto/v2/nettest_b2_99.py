""" (package A of stage 2): control of Tor via Stem, ADD_ONION from the master seed.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest nettest_b2_99 -v

Tests with a tor process: without network (DisableNetwork 1), an isolated DataDirectory, the directory
is deleted. Search for tor.exe: the variable MYRTANA_TOR_PATH, then tor from PATH (tor_control.tor_path).
If tor is not found, all tests of the module are skipped (skip, reason "tor not found"), not failed.
Addresses are not printed in the test output.

non-Tor class VersionParsingTests moved to test_b2_99_local.py
(full suite).
"""

import logging
import os
import unittest

import derive
import tor_control as tc

SEED_A = bytes(range(32))
SEED_B = bytes(range(1, 33))


def _tor_available():
    try:
        tc.tor_path()
        return True
    except tc.TorError:
        return False


TOR_SKIP_REASON = "tor not found (set MYRTANA_TOR_PATH or add tor to PATH)"


@unittest.skipUnless(_tor_available(), TOR_SKIP_REASON)
class TorProcessTests(unittest.TestCase):
    """With a local tor process, without network."""

    def test_version_of_installed_tor_meets_minimum(self):
        self.assertTrue(tc.version_ok(tc.tor_version()))

    def test_onion_address_matches_derived(self):
        expected = derive.derive_from_master_seed(SEED_A).onion_address[: -len(".onion")]
        with tc.TorNode(SEED_A) as node:
            sid = node.publish()
        self.assertEqual(sid, expected)

    def test_address_is_stable_across_restarts(self):
        with tc.TorNode(SEED_A) as n1:
            first = n1.publish()
        with tc.TorNode(SEED_A) as n2:
            second = n2.publish()
        self.assertEqual(first, second)

    def test_different_seeds_give_different_addresses(self):
        with tc.TorNode(SEED_A) as n1:
            a = n1.publish()
        with tc.TorNode(SEED_B) as n2:
            b = n2.publish()
        self.assertNotEqual(a, b)

    def test_address_not_in_logs(self):
        """The address is absent from the module log (myrtana.tor), from the exception texts and from the tor log."""
        expected = derive.derive_from_master_seed(SEED_A).onion_address[: -len(".onion")]
        records = []

        class _Cap(logging.Handler):
            def emit(self, record):
                records.append(self.format(record))

        handler = _Cap()
        logging.getLogger("myrtana.tor").addHandler(handler)
        logging.getLogger("myrtana.tor").setLevel(logging.DEBUG)
        try:
            with tc.TorNode(SEED_A) as node:
                node.publish()
                tor_log = node.log_text()
        finally:
            logging.getLogger("myrtana.tor").removeHandler(handler)
        joined = "\n".join(records) + "\n" + tor_log
        self.assertNotIn(expected, joined)

    def test_profile_removed_and_process_stopped(self):
        node = tc.TorNode(SEED_A)
        node.start()
        node.publish()
        proc = node._proc
        workdir = node._dir
        self.assertTrue(os.path.isdir(workdir))
        node.stop()
        self.assertIsNone(node._proc)
        self.assertFalse(os.path.exists(workdir))
        self.assertIsNotNone(proc.poll())


if __name__ == "__main__":
    unittest.main()
