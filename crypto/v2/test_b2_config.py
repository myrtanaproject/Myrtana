"""Settings from the environment (MYRTANA_LISTENER_MAX_CONNECTIONS) and deletion of _last records
in ReqContactRateLimiter.
Run from crypto/v2: python -m unittest test_b2_config -v
"""

import unittest
from unittest import mock

import core_entry
import link

T0 = 1_000_000_000
H = link.REQ_CONTACT_INTERVAL_MS


def ik(i):
    return i.to_bytes(32, "big")


class ListenerMaxConnectionsTests(unittest.TestCase):
    def test_default_when_unset_or_empty(self):
        self.assertEqual(core_entry.listener_max_connections({}), 64)
        self.assertEqual(core_entry.listener_max_connections(
            {core_entry.LISTENER_MAX_CONNECTIONS_ENV: ""}), 64)

    def test_valid_values_applied(self):
        for raw, want in (("1", 1), ("100", 100), ("256", 256), ("064", 64)):
            with self.subTest(raw=raw):
                self.assertEqual(core_entry.listener_max_connections(
                    {core_entry.LISTENER_MAX_CONNECTIONS_ENV: raw}), want)

    def test_out_of_bounds_or_not_number_is_error(self):
        for raw in ("0", "257", "9999", "-1", " 5", "5 ", "1.0", "abc", "1e2", "٣"):
            with self.subTest(raw=raw):
                with self.assertRaises(core_entry.ConfigError) as cm:
                    core_entry.listener_max_connections(
                        {core_entry.LISTENER_MAX_CONNECTIONS_ENV: raw})
                # the error text does not contain the variable value
                self.assertNotIn(raw, str(cm.exception))

    def test_main_returns_args_error_on_bad_value_without_starting_run(self):
        with mock.patch.dict("os.environ",
                             {core_entry.LISTENER_MAX_CONNECTIONS_ENV: "0"}), \
                mock.patch.object(core_entry, "run") as run:
            self.assertEqual(core_entry.main(["--pipe", "x"]), core_entry.EXIT_ARGS)
            run.assert_not_called()


class ReqContactRateLimiterExpiryTests(unittest.TestCase):
    def test_record_within_interval_keeps_entry_and_rule(self):
        rl = link.ReqContactRateLimiter()
        rl.record(ik(1), T0)
        self.assertFalse(rl.allowed(ik(1), T0 + H - 1))
        rl.record(ik(2), T0 + 1)
        self.assertEqual(len(rl), 2)
        self.assertFalse(rl.allowed(ik(1), T0 + H - 1))

    def test_entry_removed_after_interval_and_behavior_unchanged(self):
        rl = link.ReqContactRateLimiter()
        rl.record(ik(1), T0)
        rl.record(ik(2), T0 + H)        # the record for IK 1 has expired and is deleted
        self.assertEqual(len(rl), 1)
        self.assertTrue(rl.allowed(ik(1), T0 + H))   # the same as without deletion

    def test_exactly_at_interval_is_allowed_and_removed(self):
        rl = link.ReqContactRateLimiter()
        rl.record(ik(1), T0)
        self.assertTrue(rl.allowed(ik(1), T0 + H))
        rl.record(ik(2), T0 + H)
        self.assertEqual(len(rl), 1)

    def test_many_ik_expire_together(self):
        rl = link.ReqContactRateLimiter()
        for i in range(1000):
            rl.record(ik(i), T0)
        self.assertEqual(len(rl), 1000)
        rl.record(ik(5000), T0 + H)
        self.assertEqual(len(rl), 1)

    def test_repeat_ik_moves_to_end_and_is_not_removed_early(self):
        rl = link.ReqContactRateLimiter()
        rl.record(ik(1), T0)
        rl.record(ik(2), T0 + 10)
        rl.record(ik(1), T0 + H - 5)    # IK 1 is updated; the old mark must not be deleted earlier
        rl.record(ik(3), T0 + H + 10)   # IK 2 (T0+10) has expired, IK 1 (T0+H-5) has not yet
        self.assertFalse(rl.allowed(ik(1), T0 + H + 10))
        self.assertEqual(len(rl), 2)


if __name__ == "__main__":
    unittest.main()
