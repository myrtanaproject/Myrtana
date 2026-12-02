"""Non-Tor tests for ERR_RATE_LIMITED / ERR_STALE_REQUEST, moved from nettest_err_onion.

LocalPath and FreshOnionKeys run without Tor and
belong to the full suite. The scenario (_ErrScenario) and checks (_Checks) stay in
nettest_err_onion, which also keeps the real-Tor class B_ErrOverTor.
Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_err_onion_local -v
"""

import threading
import unittest

# Helpers only (no TestCase is imported, so discovery does not pick up Tor tests).
from nettest_err_onion import _Checks, _ErrScenario


class LocalPath(_Checks, unittest.TestCase):
    """Without Tor: Bob's route is called directly in his owning thread (run_owner)."""

    def setUp(self):
        self.ctx = _ErrScenario()
        self.addCleanup(self.ctx.close)
        self.ctx.setup_peers()

    def _send(self, req):
        return self.ctx.listener.run_owner(self.ctx.route_bob, req)

    def test_err_rate_limited_local(self):
        created, nonce, req = self.ctx.prepare_rate_limited()
        reply = self._send(req)
        self.check_rate_limited(reply, nonce, created)

    def test_err_stale_request_local(self):
        created, nonce, req = self.ctx.prepare_stale()
        reply = self._send(req)
        self.check_stale(reply, nonce, created)

    def test_both_scenarios_in_one_context_any_order(self):
        """Time cursor: both scenarios on one context (as in the Tor class), stale first."""
        created, nonce, req = self.ctx.prepare_stale()
        self.check_stale(self._send(req), nonce, created)
        created, nonce, req = self.ctx.prepare_rate_limited()
        self.check_rate_limited(self._send(req), nonce, created)

    def test_bob_route_ran_in_owner_thread_only(self):
        created, nonce, req = self.ctx.prepare_rate_limited()
        self._send(req)
        self.assertEqual(len(self.ctx.bob_thread_ids), 1)
        self.assertNotIn(threading.get_ident(), self.ctx.bob_thread_ids)


class FreshOnionKeys(unittest.TestCase):
    """Without Tor: the _ErrScenario keys are fresh for each instance."""

    def test_fresh_masters_per_instance(self):
        s1, s2 = _ErrScenario(), _ErrScenario()  # __init__ without I/O
        self.assertNotEqual(s1.MASTER_A, s2.MASTER_A)
        self.assertNotEqual(s1.MASTER_B, s2.MASTER_B)
        self.assertEqual(len(s1.MASTER_B), 64)


if __name__ == "__main__":
    unittest.main()
