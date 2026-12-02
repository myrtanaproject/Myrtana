"""Packet D, step 2: a real Windows named pipe (local_ipc_win).

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_b2_localipc_win -v

On Windows — real channels with unique names. If the channel cannot be created, the class is skipped
with a reason (not a fail without a reason). On other systems — a skip with the reason "not Windows".
"""

import os
import sys
import threading
import unittest
from unittest import mock

import local_ipc as li

if sys.platform == "win32":
    import local_ipc_win as lw
else:  # noqa: SIM108
    lw = None

WAIT = 10  # seconds to wait for the threads


def _unique_name():
    return "myrt-test-" + os.urandom(8).hex()


@unittest.skipUnless(sys.platform == "win32", "not Windows: named pipe is tested only on Windows")
class WindowsPipeTests(unittest.TestCase):

    def setUp(self):
        self.name = _unique_name()
        try:
            self.listener = lw.WindowsPipeListener(self.name)
        except li.LocalIPCError as e:
            # On Windows the channel must be created: a failure — a fail, not a skip,
            # otherwise a fault of the implementation would be hidden. The skip of the class — only outside Windows (see above).
            self.fail("named pipe not created on Windows: %s" % e)
        self.accepted = {}
        self.threads = []

    def tearDown(self):
        try:
            self.listener.close()
        finally:
            for t in self.threads:
                t.join(WAIT)

    def _serve_once(self, handler=None):
        """Accept one client in a separate thread; the result — into self.accepted."""
        def run():
            try:
                conn = self.listener.accept()
                self.accepted["conn"] = conn
                if handler is not None:
                    handler(conn)
            except Exception as e:  # noqa: BLE001
                self.accepted["err"] = e
        t = threading.Thread(target=run, daemon=True)
        self.threads.append(t)
        t.start()
        return t

    def test_roundtrip_both_ways(self):
        def echo(conn):
            msg = conn.recv_bytes()
            conn.send_bytes(b"pong:" + msg)
        t = self._serve_once(echo)
        cl = lw.connect(self.name, timeout_ms=WAIT * 1000)
        try:
            cl.send_bytes(b"ping")
            reply = cl.recv_bytes()
        finally:
            cl.close()
        t.join(WAIT)
        self.assertFalse(t.is_alive(), "server thread did not finish")
        self.assertNotIn("err", self.accepted, "accept/handler: %r" % self.accepted.get("err"))
        self.assertEqual(reply, b"pong:ping")
        self.accepted["conn"].close()

    def test_peer_sid_is_own_user(self):
        t = self._serve_once()
        cl = lw.connect(self.name, timeout_ms=WAIT * 1000)
        try:
            t.join(WAIT)
            self.assertNotIn("err", self.accepted)
            self.assertEqual(self.accepted["conn"].peer_sid(), lw.current_user_sid())
        finally:
            cl.close()
            self.accepted["conn"].close()

    def test_name_taken_refused(self):
        with self.assertRaises(li.LocalIPCError):
            lw.WindowsPipeListener(self.name)

    def test_bad_names_refused(self):
        for bad in ("", "a b", "..\\x", "x" * 200, "tab\tname"):
            with self.subTest(name_len=len(bad)):
                with self.assertRaises(li.LocalIPCError) as cm:
                    lw.WindowsPipeListener(bad)
                if bad:  # an empty string is in any text — the check is only for non-empty ones
                    self.assertNotIn(bad, str(cm.exception))

    def test_message_limit_on_send(self):
        t = self._serve_once()
        cl = lw.connect(self.name, timeout_ms=WAIT * 1000)
        try:
            with self.assertRaises(li.LocalIPCError):
                cl.send_bytes(b"x" * (lw.MAX_MESSAGE + 1))
        finally:
            cl.close()
            self.listener.close()
            t.join(WAIT)

    def test_close_unblocks_accept(self):
        t = self._serve_once()
        self.listener.close()
        t.join(WAIT)
        self.assertFalse(t.is_alive(), "accept not woken by close()")
        self.assertIsInstance(self.accepted.get("err"), li.LocalIPCError)

    def test_foreign_sid_refused(self):
        """A client with a SID outside the list of allowed ones is disconnected: accept does not return it."""
        self.listener.close()
        self.listener = lw.WindowsPipeListener(self.name, allowed_sids={"S-1-5-0-0"})
        t = self._serve_once()
        cl = lw.connect(self.name, timeout_ms=WAIT * 1000)
        try:
            t.join(2)
            self.assertTrue(t.is_alive(), "client with a foreign SID accepted")
        finally:
            cl.close()
            self.listener.close()
            t.join(WAIT)
        self.assertIsInstance(self.accepted.get("err"), li.LocalIPCError)


def _accept_in_thread(listener):
    """Accept one client in a thread. Returns (the thread, the dictionary of the result)."""
    res = {}

    def run():
        try:
            res["conn"] = listener.accept()
        except Exception as e:  # noqa: BLE001
            res["err"] = e
    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t, res


@unittest.skipUnless(sys.platform == "win32", "not Windows: named pipe is tested only on Windows")
class RolePairTests(unittest.TestCase):
    """For each role (window, core, channel) — its own list of SIDs: a foreign SID is rejected.

    The pair "role — a foreign SID": the listener of the role R with a foreign allowed list does not accept
    the account of the current process. Its own account by default is accepted by each role.
"""

    FOREIGN = "S-1-5-0-0"  # a known SID without a relation to the account of the process

    def test_each_role_refuses_foreign_sid(self):
        for role in li.ROLES:
            with self.subTest(role=role):
                name = _unique_name()
                lst = li.open_listener(name, role, allowed_sids={self.FOREIGN})
                t, res = _accept_in_thread(lst)
                cl = lw.connect(name, timeout_ms=WAIT * 1000)
                try:
                    t.join(2)
                    self.assertTrue(t.is_alive(), "role %s accepted a foreign SID" % role)
                finally:
                    cl.close()
                    lst.close()
                    t.join(WAIT)
                self.assertIsInstance(res.get("err"), li.LocalIPCError)

    def test_each_role_accepts_own_sid_by_default(self):
        own = lw.current_user_sid()
        for role in li.ROLES:
            with self.subTest(role=role), mock.patch.dict(os.environ, clear=False):
                for key in [k for k in os.environ if k.startswith(li.SIDS_ENV_PREFIX)]:
                    del os.environ[key]  # without the variables: the account of the process by default
                name = _unique_name()
                lst = li.open_listener(name, role)
                t, res = _accept_in_thread(lst)
                cl = lw.connect(name, timeout_ms=WAIT * 1000)
                try:
                    t.join(WAIT)
                    self.assertNotIn("err", res, "role %s did not accept its own account" % role)
                    self.assertEqual(res["conn"].peer_sid(), own)
                finally:
                    cl.close()
                    if "conn" in res:
                        res["conn"].close()
                    lst.close()
                    t.join(WAIT)

    def test_env_list_of_role_refuses_own_sid_and_other_roles_unaffected(self):
        """The variable MYRTANA_SIDS_<ROLE> with a foreign SID rejects the account of the process in this role
        and does not affect the other roles (they have the account of the process by default)."""
        prefix = li.SIDS_ENV_PREFIX
        for role in li.ROLES:
            with self.subTest(role=role):
                with mock.patch.dict(os.environ, clear=False):
                    for key in [k for k in os.environ if k.startswith(prefix)]:
                        del os.environ[key]
                    os.environ[prefix + role.upper()] = self.FOREIGN
                    name = _unique_name()
                    lst = li.open_listener(name, role)  # the list — from the variable of the role
                    t, res = _accept_in_thread(lst)
                    cl = lw.connect(name, timeout_ms=WAIT * 1000)
                    try:
                        t.join(2)
                        self.assertTrue(t.is_alive(), "role %s accepted the account with a foreign list" % role)
                    finally:
                        cl.close()
                        lst.close()
                        t.join(WAIT)
                    self.assertIsInstance(res.get("err"), li.LocalIPCError)
                    for other in li.ROLES:
                        if other == role:
                            continue
                        name2 = _unique_name()
                        lst2 = li.open_listener(name2, other)
                        t2, res2 = _accept_in_thread(lst2)
                        cl2 = lw.connect(name2, timeout_ms=WAIT * 1000)
                        try:
                            t2.join(WAIT)
                            self.assertNotIn("err", res2,
                                             "variable %s affected role %s" % (role, other))
                        finally:
                            cl2.close()
                            if "conn" in res2:
                                res2["conn"].close()
                            lst2.close()
                            t2.join(WAIT)


@unittest.skipUnless(sys.platform == "win32", "not Windows: named pipe is tested only on Windows")
class ServerIdentityTests(unittest.TestCase):
    """P1: the client checks the owner of the process of the server of the channel by the list of SIDs of the role of the server."""

    FOREIGN = "S-1-5-0-0"

    def test_own_server_accepted(self):
        name = _unique_name()
        lst = lw.WindowsPipeListener(name)
        t, res = _accept_in_thread(lst)
        cl = lw.connect(name, timeout_ms=WAIT * 1000, allowed_server_sids=[lw.current_user_sid()])
        try:
            t.join(WAIT)
            self.assertNotIn("err", res, "own server rejected: %r" % res.get("err"))
        finally:
            cl.close()
            if "conn" in res:
                res["conn"].close()
            lst.close()
            t.join(WAIT)

    def test_foreign_server_refused_and_handle_released(self):
        name = _unique_name()
        lst = lw.WindowsPipeListener(name)
        try:
            with self.assertRaises(li.LocalIPCError) as cm:
                lw.connect(name, timeout_ms=WAIT * 1000, allowed_server_sids=[self.FOREIGN])
            self.assertIn("not in the list", str(cm.exception))
            self.assertNotIn(self.FOREIGN, str(cm.exception))
        finally:
            lst.close()

    def test_empty_server_list_refused(self):
        name = _unique_name()
        lst = lw.WindowsPipeListener(name)
        try:
            with self.assertRaises(li.LocalIPCError):
                lw.connect(name, timeout_ms=WAIT * 1000, allowed_server_sids=[])
        finally:
            lst.close()

    def test_connect_client_uses_server_role_list(self):
        """connect_client(name, server_role): the list is taken from MYRTANA_SIDS_<ROLE> of the server."""
        prefix = li.SIDS_ENV_PREFIX
        name_bad = _unique_name()
        name_ok = _unique_name()
        lst_bad = lw.WindowsPipeListener(name_bad)
        lst_ok = lw.WindowsPipeListener(name_ok)
        t, res = _accept_in_thread(lst_ok)
        try:
            with mock.patch.dict(os.environ, clear=False):
                for key in [k for k in os.environ if k.startswith(prefix)]:
                    del os.environ[key]
                os.environ[prefix + "CORE"] = self.FOREIGN
                with self.assertRaises(li.LocalIPCError):
                    li.connect_client(name_bad, "core")  # the server is not from the list of the role core
                conn = li.connect_client(name_ok, "window")  # there is no list of the window: the account of the process
                t.join(WAIT)
                self.assertNotIn("err", res)
                conn.close()
                res.get("conn") and res["conn"].close()
        finally:
            lst_bad.close()
            lst_ok.close()
            t.join(WAIT)


class NoOsDependencyTests(unittest.TestCase):
    """The module does not depend on the old package channel."""

    def test_no_channel_import(self):
        path = os.path.join(os.path.dirname(os.path.abspath(li.__file__)), "local_ipc_win.py")
        with open(path, encoding="utf-8") as f:
            text = f.read()
        self.assertNotIn("import channel", text)
        self.assertNotIn("from channel", text)


if __name__ == "__main__":
    unittest.main()
