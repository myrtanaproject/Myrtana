"""Tests of Tor bridges (tor_bridges) and their connection in TorNode / SocksTor.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_b2_bridges -v
Without tor and without network: Popen is substituted, environment variables are substituted through
mock.patch.dict. All bridge values, fingerprints and paths are fictional.
"""

import logging
import os
import shutil
import tempfile
import unittest
from unittest import mock

import tor_bridges as tb
import tor_control
import onion_transport as ot
from tor_control import TorError

FP = "A" * 40
FAKE1 = "obfs4 192.0.2.1:443 %s cert=%s iat-mode=0" % (FP, "A" * 44)
FAKE2 = "obfs4 198.51.100.7:9001 %s cert=%s iat-mode=1" % ("B" * 40, "B" * 44)
SEED = b"\x01" * 32


def _env(**kw):
    """Environment without real bridge variables plus the given ones."""
    env = {k: v for k, v in os.environ.items() if k not in (tb.ENV_BRIDGES, tb.ENV_OBFS4_PATH)}
    env.update(kw)
    return mock.patch.dict(os.environ, env, clear=True)


class _Stop(Exception):
    pass


class _LogCapture(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.text = []

    def emit(self, record):
        self.text.append(record.getMessage())


def _tor_mocks():
    return (mock.patch.object(tor_control, "tor_path", return_value="fake_tor"),
            mock.patch.object(tor_control, "tor_version", return_value="0.4.9.16"),
            mock.patch.object(tor_control, "version_ok", return_value=True))


class _Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="myrt bridges ")  # a directory with a space
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.exe = os.path.join(self.tmp, "lyrebird.exe")
        with open(self.exe, "wb") as f:
            f.write(b"x")


class ParseTests(unittest.TestCase):
    def test_separators(self):
        self.assertEqual(tb.parse_bridges("a1 b2;c3 d4\ne5 f6"), ["a1 b2", "c3 d4", "e5 f6"])

    def test_prefix_any_case(self):
        r = tb.parse_bridges("Bridge x1 y2;BRIDGE x3 y4\nbridge x5 y6")
        self.assertEqual(r, ["x1 y2", "x3 y4", "x5 y6"])

    def test_empty_lines_ignored(self):
        self.assertEqual(tb.parse_bridges(";\n\n a1 b2 ;;\r\n"), ["a1 b2"])
        self.assertEqual(tb.parse_bridges(""), [])

    def test_bad_chars_no_value_leak(self):
        for bad in ("obfs4 SECRETVAL#c", 'obfs4 SECRETVAL"q', "obfs4 SECRETVAL\u0444"):
            with self.assertRaises(TorError) as cm:
                tb.parse_bridges(bad)
            self.assertNotIn("SECRETVAL", str(cm.exception))

    def test_bare_prefix_rejected(self):
        for bad in ("Bridge", "Bridge   ", "bridge"):
            with self.assertRaises(TorError) as cm:
                tb.parse_bridges(bad)
            # The message legitimately names the prefix ("after the Bridge prefix");
            # apart from this fixed phrase, the value of the string must not appear.
            msg = str(cm.exception).replace("after the Bridge prefix", "").replace(tb.ENV_BRIDGES, "")
            self.assertNotIn(bad.strip(), msg)
            self.assertNotIn("bridge", msg.lower())

    def test_bare_prefix_returns_no_bridge(self):
        result = None
        try:
            result = tb.parse_bridges("Bridge")
        except TorError:
            pass
        self.assertFalse(result)

    def test_prefix_with_fictional_bridge(self):
        r = tb.parse_bridges("Bridge obfs4 192.0.2.1:443 AAAA cert=AAAA iat-mode=0")
        self.assertEqual(len(r), 1)
        self.assertTrue(r[0].startswith("obfs4 "))
        self.assertFalse(r[0].startswith("Bridge "))


class RequestedTests(unittest.TestCase):
    def test_requested(self):
        with _env():
            self.assertFalse(tb.bridges_requested())
        with _env(**{tb.ENV_BRIDGES: ""}):
            self.assertFalse(tb.bridges_requested())
        with _env(**{tb.ENV_BRIDGES: FAKE1}):
            self.assertTrue(tb.bridges_requested())


class ConfigTests(_Base):
    def test_none_without_env(self):
        with _env():
            self.assertIsNone(tb.bridge_config())
        with _env(**{tb.ENV_OBFS4_PATH: self.exe}):
            self.assertIsNone(tb.bridge_config())

    def test_missing_path_var(self):
        with _env(**{tb.ENV_BRIDGES: FAKE1}):
            with self.assertRaises(TorError) as cm:
                tb.bridge_config()
        msg = str(cm.exception)
        self.assertIn(tb.ENV_OBFS4_PATH, msg)
        self.assertNotIn("192.0.2.1", msg)
        self.assertNotIn(FP, msg)

    def test_nonexistent_path_short_name_only(self):
        p = os.path.join(self.tmp, "sub", "nolyre.exe")
        with _env(**{tb.ENV_BRIDGES: FAKE1, tb.ENV_OBFS4_PATH: p}):
            with self.assertRaises(TorError) as cm:
                tb.bridge_config()
        msg = str(cm.exception)
        self.assertIn("nolyre.exe", msg)
        self.assertNotIn(self.tmp, msg)
        self.assertNotIn(os.path.dirname(p), msg)
        self.assertNotIn("192.0.2.1", msg)

    def test_ok(self):
        raw = "Bridge %s;%s" % (FAKE1, FAKE2)
        with _env(**{tb.ENV_BRIDGES: raw, tb.ENV_OBFS4_PATH: self.exe}):
            cfg = tb.bridge_config()
        self.assertIsInstance(cfg, tb.BridgeConfig)
        lines = cfg.text.splitlines()
        self.assertIn("UseBridges 1", lines)
        self.assertTrue(any(l.startswith("ClientTransportPlugin obfs4 exec ") for l in lines))
        self.assertEqual([l for l in lines if l.startswith("Bridge ")],
                         ["Bridge " + FAKE1, "Bridge " + FAKE2])
        self.assertNotIn("Bridge Bridge", cfg.text)
        self.assertEqual(list(cfg.bridges), [FAKE1, FAKE2])
        self.assertNotIn("192.0.2.1", repr(cfg))

    def test_path_with_space(self):
        self.assertIn(" ", self.exe)
        with _env(**{tb.ENV_BRIDGES: FAKE1, tb.ENV_OBFS4_PATH: self.exe}):
            cfg = tb.bridge_config()
        line = [l for l in cfg.text.splitlines() if l.startswith("ClientTransportPlugin")][0]
        x = line[len("ClientTransportPlugin obfs4 exec "):]
        self.assertNotIn(" ", x)
        if cfg.cwd is None:
            # branch 1: the short 8.3 name
            self.assertTrue(os.path.isfile(x), "exec path must exist")
        else:
            # branch 2: the working directory is the file's directory, the torrc has only the name
            self.assertEqual(os.path.normcase(cfg.cwd), os.path.normcase(os.path.dirname(self.exe)))
            self.assertIn(x, ("lyrebird.exe", "./lyrebird.exe"))


class ScrubTests(unittest.TestCase):
    def test_scrub(self):
        text = ("conn %s via 192.0.2.1:443 fp %s cert=AAAAAAAAAAAAAAAAAAAA "
                "host abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion "
                "addr 203.0.113.9 end") % (FAKE1, FP)
        out = tb.scrub_log(text, [FAKE1])
        for s in ("192.0.2.1", "203.0.113.9", FP, "AAAAAAAAAAAAAAAAAAAA", ".onion"):
            self.assertNotIn(s, out)

    def test_parts_of_bridge(self):
        out = tb.scrub_log("note PARTONE12345 here", ["obfs4 PARTONE12345 short"])
        self.assertNotIn("PARTONE12345", out)

    def test_unchanged(self):
        t = "Bootstrapped 100% (done): Done"
        self.assertEqual(tb.scrub_log(t, [FAKE1]), t)
        self.assertEqual(tb.scrub_log(t), t)


class NodeTorrcTests(_Base):
    """We substitute tor_path/version and Popen; the torrc is read at the moment of the Popen call."""

    def _run(self, make, network, env):
        captured = {}

        def fake_popen(args, **kw):
            with open(args[args.index("-f") + 1], encoding="ascii") as f:
                captured["torrc"] = f.read()
            captured["cwd"] = kw.get("cwd")
            raise _Stop()

        obj = make(network)
        p1, p2, p3 = _tor_mocks()
        with _env(**env), p1, p2, p3, mock.patch("subprocess.Popen", side_effect=fake_popen):
            with self.assertRaises(_Stop):
                obj.start()
        d = getattr(obj, "_dir", None)
        if d:
            self.addCleanup(shutil.rmtree, d, True)
        return captured

    def _env_on(self):
        return {tb.ENV_BRIDGES: FAKE1, tb.ENV_OBFS4_PATH: self.exe}

    def _makers(self):
        return (("TorNode", lambda n: tor_control.TorNode(SEED, network=n)),
                ("SocksTor", lambda n: ot.SocksTor(network=n)))

    def test_no_network_no_bridges(self):
        for name, mk in self._makers():
            with self.subTest(name):
                c = self._run(mk, False, self._env_on())
                self.assertNotIn("UseBridges", c["torrc"])
                self.assertNotIn("Bridge ", c["torrc"])
                self.assertNotIn("192.0.2.1", c["torrc"])
                self.assertIsNone(c["cwd"])

    def test_network_without_env_unchanged(self):
        for name, mk in self._makers():
            with self.subTest(name):
                c = self._run(mk, True, {})
                self.assertNotIn("UseBridges", c["torrc"])
                self.assertIn("DisableNetwork 0", c["torrc"])

    def test_network_with_bridges(self):
        for name, mk in self._makers():
            with self.subTest(name):
                c = self._run(mk, True, self._env_on())
                self.assertIn("UseBridges 1\n", c["torrc"])
                self.assertIn("ClientTransportPlugin obfs4 exec ", c["torrc"])
                self.assertIn("Bridge " + FAKE1 + "\n", c["torrc"])
                self.assertIn("DisableNetwork 0", c["torrc"])


class LogTests(_Base):
    def _capture(self, names):
        cap = _LogCapture()
        loggers = [logging.getLogger(n) for n in names]
        old = [(l, l.level) for l in loggers]
        for l in loggers:
            l.addHandler(cap)
            l.setLevel(logging.DEBUG)

        def restore():
            for l, lv in old:
                l.removeHandler(cap)
                l.setLevel(lv)
        self.addCleanup(restore)
        return cap

    def test_config_error_not_logged_with_values(self):
        cap = self._capture(["myrtana.tor", "myrtana.onion"])
        for mk in (lambda: tor_control.TorNode(SEED, network=True),
                   lambda: ot.SocksTor(network=True)):
            p1, p2, p3 = _tor_mocks()
            # MYRTANA_OBFS4_PATH not set -> TorError (configuration)
            with _env(**{tb.ENV_BRIDGES: FAKE1}), p1, p2, p3, \
                    mock.patch("subprocess.Popen", side_effect=_Stop):
                with self.assertRaises(TorError) as cm:
                    mk().start()
                self.assertNotIn("192.0.2.1", str(cm.exception))
        joined = "\n".join(cap.text)
        for s in ("192.0.2.1", FP, "cert=", "obfs4"):
            self.assertNotIn(s, joined)

    def test_success_log_has_no_values(self):
        cap = self._capture(["myrtana.onion"])
        p1, p2, p3 = _tor_mocks()
        s = ot.SocksTor(network=True, startup_timeout=0)
        self.addCleanup(lambda: s._dir and shutil.rmtree(s._dir, True))
        with _env(**{tb.ENV_BRIDGES: FAKE1, tb.ENV_OBFS4_PATH: self.exe}), p1, p2, p3, \
                mock.patch("subprocess.Popen", return_value=mock.Mock(poll=lambda: 1)), \
                mock.patch("socket.create_connection", side_effect=OSError):
            with self.assertRaises(ot.TransportError):
                s.start()
        joined = "\n".join(cap.text)
        for x in ("192.0.2.1", FP, "cert=", self.tmp):
            self.assertNotIn(x, joined)


if __name__ == "__main__":
    unittest.main()
