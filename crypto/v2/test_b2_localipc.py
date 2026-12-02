"""Package D, step 2: the interface of the local channel without OS binding (local_ipc).

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_b2_localipc -v
There are no real channels here: the interface, the platform stubs and the absence of dependencies are checked.
"""

import os
import unittest

import local_ipc as li


class InterfaceTests(unittest.TestCase):
    def test_interfaces_are_abstract(self):
        with self.assertRaises(TypeError):
            li.LocalConnection()
        with self.assertRaises(TypeError):
            li.LocalListener()

    def test_connection_methods_declared(self):
        for name in ("recv_bytes", "send_bytes", "peer_sid", "close"):
            self.assertIn(name, li.LocalConnection.__abstractmethods__)

    def test_listener_methods_declared(self):
        self.assertEqual(li.LocalListener.__abstractmethods__, frozenset({"accept", "close"}))


class PlatformStubTests(unittest.TestCase):
    def test_linux_refused_with_package_d_text(self):
        with self.assertRaises(li.LocalIPCError) as cm:
            li.open_listener("name", "core", platform="linux")
        self.assertIn(li.NOT_IMPLEMENTED_TEXT, str(cm.exception))

    def test_macos_refused_with_package_d_text(self):
        with self.assertRaises(li.LocalIPCError) as cm:
            li.open_listener("name", "core", platform="darwin")
        self.assertIn(li.NOT_IMPLEMENTED_TEXT, str(cm.exception))

    def test_unknown_platform_refused(self):
        with self.assertRaises(li.LocalIPCError):
            li.open_listener("name", "core", platform="plan9")

    def test_name_not_in_error_text(self):
        secret = "myrtana-secret-pipe-name-7c1f"
        for p in ("linux", "darwin", "plan9"):
            with self.assertRaises(li.LocalIPCError) as cm:
                li.open_listener(secret, "core", platform=p)
            self.assertNotIn(secret, str(cm.exception))

    def test_connect_client_stub_refused_on_linux(self):
        with self.assertRaises(li.LocalIPCError) as cm:
            li.connect_client("name", "window", platform="linux")
        self.assertIn(li.NOT_IMPLEMENTED_TEXT, str(cm.exception))


class SidListTests(unittest.TestCase):
    GOOD = "S-1-5-21-1-2-3-1001"

    def test_valid_lists_accepted(self):
        self.assertEqual(li.check_sids([self.GOOD]), [self.GOOD])
        self.assertEqual(li.check_sids((self.GOOD,)), [self.GOOD])
        self.assertEqual(li.check_sids({self.GOOD}), [self.GOOD])

    def test_empty_refused(self):
        for bad in ([], (), set()):
            with self.subTest(bad=type(bad).__name__):
                with self.assertRaises(li.LocalIPCError):
                    li.check_sids(bad)

    def test_string_refused(self):
        # otherwise the string would be split into characters and would give "forbid everyone"
        with self.assertRaises(li.LocalIPCError):
            li.check_sids(self.GOOD)

    def test_bad_format_refused_without_echo(self):
        secret = "not-SID-secret-93"
        with self.assertRaises(li.LocalIPCError) as cm:
            li.check_sids([secret])
        self.assertNotIn(secret, str(cm.exception))

    def test_env_with_only_separators_refused(self):
        with self.assertRaises(li.LocalIPCError):
            li.allowed_sids_from_env("core", environ={"MYRTANA_SIDS_CORE": " , ,"})


class RoleTests(unittest.TestCase):
    """The window, core and channel roles: each with its own list of allowed SIDs (step A of package D)."""

    def test_three_roles(self):
        self.assertEqual(li.ROLES, ("window", "core", "channel"))

    def test_unknown_role_refused_everywhere(self):
        with self.assertRaises(li.LocalIPCError):
            li.check_role("admin")
        with self.assertRaises(li.LocalIPCError):
            li.open_listener("name", "admin", platform="linux")
        with self.assertRaises(li.LocalIPCError):
            li.connect_client("name", "admin", platform="linux")
        with self.assertRaises(li.LocalIPCError):
            li.allowed_sids_from_env("admin", environ={})

    def test_env_unset_means_none(self):
        for role in li.ROLES:
            self.assertIsNone(li.allowed_sids_from_env(role, environ={}))
            self.assertIsNone(li.allowed_sids_from_env(role, environ={li.SIDS_ENV_PREFIX
                                                                       + role.upper(): "  "}))

    def test_env_per_role_and_only_its_own_variable(self):
        env = {"MYRTANA_SIDS_WINDOW": "S-1-5-21-1-2-3-1001, S-1-5-21-1-2-3-1002",
               "MYRTANA_SIDS_CORE": "S-1-5-21-1-2-3-2001"}
        self.assertEqual(li.allowed_sids_from_env("window", environ=env),
                         ["S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1002"])
        self.assertEqual(li.allowed_sids_from_env("core", environ=env), ["S-1-5-21-1-2-3-2001"])
        self.assertIsNone(li.allowed_sids_from_env("channel", environ=env))

    def test_env_bad_sid_refused_without_echo(self):
        secret = "S-1-5-21-secret-not-a-sid"
        env = {"MYRTANA_SIDS_CORE": "S-1-5-21-1-2-3-2001," + secret}
        with self.assertRaises(li.LocalIPCError) as cm:
            li.allowed_sids_from_env("core", environ=env)
        self.assertNotIn(secret, str(cm.exception))
        self.assertNotIn("S-1-5-21-1-2-3-2001", str(cm.exception))

    def test_env_name_per_role(self):
        self.assertEqual(li.SIDS_ENV_PREFIX + "WINDOW", "MYRTANA_SIDS_WINDOW")
        self.assertEqual(li.SIDS_ENV_PREFIX + "CORE", "MYRTANA_SIDS_CORE")
        self.assertEqual(li.SIDS_ENV_PREFIX + "CHANNEL", "MYRTANA_SIDS_CHANNEL")


class NoOsDependencyTests(unittest.TestCase):
    def test_module_has_no_channel_or_ctypes_import(self):
        path = os.path.join(os.path.dirname(os.path.abspath(li.__file__)), "local_ipc.py")
        with open(path, encoding="utf-8") as f:
            text = f.read()
        self.assertNotIn("import channel", text)
        self.assertNotIn("from channel", text)
        self.assertNotIn("ctypes", text)


if __name__ == "__main__":
    unittest.main()
