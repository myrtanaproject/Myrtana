"""Tor start hardening without tor and without network.

M3: the torrc is ASCII; a non-ASCII temporary directory (a Cyrillic profile) is passed by its 8.3 name.
M2: the control port is authenticated only by SAFECOOKIE with the cookie of our own DataDirectory;
    a fake server on the port (NULL authentication, a wrong server hash) gets nothing.

Run from crypto\\v2:  python -B -m unittest test_b2_tor_hardening -v
"""

import os
import shutil
import socket
import sys
import tempfile
import threading
import unittest
from unittest import mock

import tor_bridges as tb
import tor_control
from tor_control import TorError

SEED = bytes(range(64))


class TorrcDirTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="myrt torrc ")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_ascii_unchanged(self):
        self.assertEqual(tb.torrc_dir(self.tmp), os.path.abspath(self.tmp))

    def test_non_ascii_uses_short_name(self):
        d = os.path.join(self.tmp, "\u043f\u0440\u043e\u0444\u0438\u043b\u044c")
        os.mkdir(d)
        with mock.patch.object(tb, "_win_short_path", return_value="C:\\SHORT~1\\PROF~1"):
            self.assertEqual(tb.torrc_dir(d), "C:\\SHORT~1\\PROF~1")

    def test_non_ascii_without_short_name_error_has_no_path(self):
        # as in real use: the user's (non-ASCII) name is a parent, the last part is myrt_tor_*
        d = os.path.join(self.tmp, "\u043f\u0440\u043e\u0444\u0438\u043b\u044c", "myrt_tor_x")
        os.makedirs(d)
        for short in (None, d):  # no 8.3 name / the "short" name is still non-ASCII
            with mock.patch.object(tb, "_win_short_path", return_value=short):
                with self.assertRaises(TorError) as cm:
                    tb.torrc_dir(d)
                self.assertNotIn(self.tmp, str(cm.exception))
                self.assertNotIn("\u043f\u0440\u043e\u0444", str(cm.exception))

    def _start_capture(self, make):
        """tor_path/version and Popen are substituted; the torrc is read at the Popen call."""
        captured = {}

        class _Stop(Exception):
            pass

        def fake_popen(args, **kw):
            captured["args"] = args
            with open(args[args.index("-f") + 1], encoding="ascii") as f:
                captured["torrc"] = f.read()
            raise _Stop()

        cyr = tempfile.mkdtemp(prefix="\u043f\u0440\u043e\u0444_", dir=self.tmp)
        obj = make()
        with mock.patch.object(tor_control, "tor_path", return_value="tor.exe"), \
                mock.patch.object(tor_control, "tor_version", return_value=(0, 4, 9, 16)), \
                mock.patch.object(tb, "_win_short_path", return_value=self.tmp), \
                mock.patch("tempfile.mkdtemp", return_value=cyr), \
                mock.patch("subprocess.Popen", side_effect=fake_popen):
            with self.assertRaises(_Stop):
                obj.start()
        return captured

    def test_torrc_paths_ascii_for_node_and_socks(self):
        import onion_transport as ot
        for name, make in (("TorNode", lambda: tor_control.TorNode(SEED)),
                           ("SocksTor", lambda: ot.SocksTor(network=False))):
            with self.subTest(name):
                c = self._start_capture(make)
                c["torrc"].encode("ascii")
                self.assertIn("DataDirectory " + os.path.join(self.tmp, "data") + "\n", c["torrc"])
                self.assertIn("Log notice file " + os.path.join(self.tmp, "tor.log") + "\n", c["torrc"])
                self.assertEqual(c["args"][-1], os.path.join(self.tmp, "torrc"))


# --- M2: SAFECOOKIE only, the owner of the port --------------------------------------

class _FakeControl:
    """A fake control port: PROTOCOLINFO says NULL; AUTHCHALLENGE gets a wrong server hash
    (or, with cookie=..., the correct one, as tor computes it). Records every command."""

    def __init__(self, cookie=None, challenge=True):
        self.cookie = cookie
        self.challenge = challenge
        self.lines = []
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(4)
        self.port = self.srv.getsockname()[1]
        self._stop = False
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def close(self):
        self._stop = True
        try:
            socket.create_connection(("127.0.0.1", self.port), timeout=1).close()
        except OSError:
            pass
        self.srv.close()
        self.thread.join(5)

    def _run(self):
        while not self._stop:
            try:
                conn, _ = self.srv.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn):
        import hashlib
        import hmac
        f = conn.makefile("rb")
        try:
            for raw in f:
                line = raw.decode("ascii", "replace").rstrip("\r\n")
                self.lines.append(line)
                cmd = line.split(" ", 1)[0].upper()
                if cmd == "PROTOCOLINFO":
                    out = ('250-PROTOCOLINFO 1\r\n250-AUTH METHODS=NULL\r\n'
                           '250-VERSION Tor="0.4.9.16"\r\n250 OK\r\n')
                elif cmd == "AUTHCHALLENGE":
                    if not self.challenge:
                        out = "514 Authentication required.\r\n"
                    else:
                        client_nonce = bytes.fromhex(line.split()[2])
                        server_nonce = os.urandom(32)
                        if self.cookie is None:
                            server_hash = os.urandom(32)
                        else:
                            server_hash = hmac.new(
                                b"Tor safe cookie authentication server-to-controller hash",
                                self.cookie + client_nonce + server_nonce, hashlib.sha256).digest()
                        out = "250 AUTHCHALLENGE SERVERHASH=%s SERVERNONCE=%s\r\n" % (
                            server_hash.hex().upper(), server_nonce.hex().upper())
                else:
                    out = "250 OK\r\n"  # AUTHENTICATE (with anything), GETINFO, ADD_ONION ...
                conn.sendall(out.encode("ascii"))
        except OSError:
            pass
        finally:
            f.close()
            conn.close()


def _sent(lines, *prefixes):
    return [l for l in lines if l.upper().startswith(prefixes)]


class SafeCookieTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="myrt_cookie_")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.cookie_path = os.path.join(self.tmp, "control_auth_cookie")
        self.cookie = os.urandom(32)
        with open(self.cookie_path, "wb") as f:
            f.write(self.cookie)

    def _fake(self, **kw):
        srv = _FakeControl(**kw)
        self.addCleanup(srv.close)
        return srv

    def _controller(self, port):
        from stem.control import Controller
        ctl = Controller.from_port(port=port)
        self.addCleanup(ctl.close)
        return ctl

    def test_null_server_with_wrong_hash_refused(self):
        srv = self._fake()
        ctl = self._controller(srv.port)
        with self.assertRaises(TorError) as cm:
            tor_control.authenticate_safecookie(ctl, self.cookie_path, timeout=2)
        self.assertNotIn(self.tmp, str(cm.exception))
        self.assertEqual(_sent(srv.lines, "AUTHENTICATE", "PROTOCOLINFO"), [])
        self.assertEqual(len(_sent(srv.lines, "AUTHCHALLENGE SAFECOOKIE ")), 1)
        self.assertFalse(ctl.is_authenticated())

    def test_server_without_safecookie_refused(self):
        srv = self._fake(challenge=False)
        ctl = self._controller(srv.port)
        with self.assertRaises(TorError):
            tor_control.authenticate_safecookie(ctl, self.cookie_path, timeout=2)
        self.assertEqual(_sent(srv.lines, "AUTHENTICATE", "PROTOCOLINFO"), [])

    def test_missing_cookie_refused_after_timeout(self):
        srv = self._fake()
        ctl = self._controller(srv.port)
        with self.assertRaises(TorError):
            tor_control.authenticate_safecookie(ctl, os.path.join(self.tmp, "none"), timeout=0.5)
        self.assertEqual(srv.lines, [])

    def test_correct_server_hash_accepted(self):
        srv = self._fake(cookie=self.cookie)
        ctl = self._controller(srv.port)
        tor_control.authenticate_safecookie(ctl, self.cookie_path, timeout=2)
        self.assertTrue(ctl.is_authenticated())
        self.assertEqual(len(_sent(srv.lines, "AUTHENTICATE ")), 1)
        self.assertEqual(_sent(srv.lines, "PROTOCOLINFO"), [])

    def _start_node_on(self, srv, owner_check=True):
        """TorNode.start with tor substituted; the control port is the fake server; the DataDirectory
        already holds a cookie (as if our tor had written it)."""
        work = tempfile.mkdtemp(prefix="myrt_tor_", dir=self.tmp)
        os.mkdir(os.path.join(work, "data"))
        with open(os.path.join(work, "data", tor_control.COOKIE_FILE), "wb") as f:
            f.write(self.cookie)
        node = tor_control.TorNode(SEED, startup_timeout=2)
        proc = mock.Mock(pid=os.getpid() + 1)
        proc.poll.return_value = None
        patches = [mock.patch.object(tor_control, "tor_path", return_value="tor.exe"),
                   mock.patch.object(tor_control, "tor_version", return_value=(0, 4, 9, 16)),
                   mock.patch.object(tor_control, "_free_port", return_value=srv.port),
                   mock.patch("tempfile.mkdtemp", return_value=work),
                   mock.patch("subprocess.Popen", return_value=proc)]
        if not owner_check:
            patches.append(mock.patch.object(tor_control, "check_port_owner"))
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        with self.assertRaises(TorError) as cm:
            node.start()
        with self.assertRaises(TorError):
            node.publish()
        self.assertIsNone(node._dir)
        self.assertFalse(os.path.exists(work))
        self.assertEqual(_sent(srv.lines, "AUTHENTICATE", "ADD_ONION", "PROTOCOLINFO"), [])
        return str(cm.exception)

    def test_node_fake_null_server_never_gets_key(self):
        """The fake server answers NULL to PROTOCOLINFO and a wrong hash: no AUTHENTICATE, no ADD_ONION."""
        srv = self._fake()
        msg = self._start_node_on(srv, owner_check=False)
        self.assertIn("SAFECOOKIE", msg)
        self.assertEqual(len(_sent(srv.lines, "AUTHCHALLENGE SAFECOOKIE ")), 1)

    @unittest.skipUnless(os.name == "nt", "the TCP owner table: Windows only")
    def test_node_foreign_port_owner_refused_before_any_command(self):
        srv = self._fake()
        msg = self._start_node_on(srv, owner_check=True)
        self.assertIn("another process", msg)
        self.assertEqual(srv.lines, [])


@unittest.skipUnless(os.name == "nt", "the TCP owner table: Windows only")
class PortOwnerTests(unittest.TestCase):
    def test_own_listener_found(self):
        s = socket.socket()
        self.addCleanup(s.close)
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        port = s.getsockname()[1]
        self.assertEqual(tor_control._listener_pids(port), {os.getpid()})
        tor_control.check_port_owner(port, os.getpid())
        with self.assertRaises(TorError):
            tor_control.check_port_owner(port, os.getpid() + 1)

    def test_no_listener_refused(self):
        port = tor_control._free_port()
        self.assertEqual(tor_control._listener_pids(port), set())
        with self.assertRaises(TorError):
            tor_control.check_port_owner(port, os.getpid())

    def test_unknown_table_not_checked(self):
        with mock.patch.object(tor_control, "_listener_pids", return_value=None):
            tor_control.check_port_owner(1, os.getpid())

    def test_socks_port_of_foreign_process_refused(self):
        """SocksTor: a foreign listener on the SOCKS port -> TransportError, the port is not used."""
        import onion_transport as ot
        s = socket.socket()
        self.addCleanup(s.close)
        s.bind(("127.0.0.1", 0))
        s.listen(4)
        port = s.getsockname()[1]
        st = ot.SocksTor(network=False, startup_timeout=2)
        proc = mock.Mock(pid=os.getpid() + 1)
        proc.poll.return_value = None
        with mock.patch.object(tor_control, "tor_path", return_value="tor.exe"), \
                mock.patch.object(tor_control, "tor_version", return_value=(0, 4, 9, 16)), \
                mock.patch.object(ot, "_free_port", return_value=port), \
                mock.patch("subprocess.Popen", return_value=proc):
            with self.assertRaises(ot.TransportError):
                st.start()
        self.assertIsNone(st.socks_port)
        self.assertIsNone(st._dir)


if __name__ == "__main__":
    unittest.main()
