"""Tests: tor.exe must start without a console window; nothing else about the start changes.

No real Tor is started: subprocess.Popen is replaced by a fake whose poll() returns 1,
so the start code fails fast and cleans up.
"""
import os
import subprocess
import sys
import unittest
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(_HERE), "crypto", "v2"))
sys.path.insert(0, _HERE)

import onion_transport as ot  # noqa: E402
import tor_control  # noqa: E402

FAKE_TOR = os.path.join("fake", "tor.exe")


class _FakeProc:
    def poll(self):
        return 1

    def kill(self):
        pass

    def wait(self, timeout=None):
        return 1


class _Recorder:
    def __init__(self):
        self.args = None
        self.kwargs = None
        self.torrc_text = None

    def __call__(self, args, **kwargs):
        self.args = list(args)
        self.kwargs = kwargs
        with open(args[2], encoding="ascii") as f:
            self.torrc_text = f.read()
        return _FakeProc()


def _run_start(kind):
    """Run the start code of the given class with a fake Popen; return (recorder, exception)."""
    rec = _Recorder()
    patches = [
        mock.patch("subprocess.Popen", side_effect=rec),
        mock.patch("tor_control.tor_path", return_value=FAKE_TOR),
        mock.patch("tor_control.tor_version", return_value="9.9.9.9"),
        mock.patch("tor_control.version_ok", return_value=True),
        mock.patch("socket.create_connection", side_effect=OSError("no port")),
        mock.patch("time.sleep", lambda *_: None),
    ]
    for p in patches:
        p.start()
    try:
        if kind == "socks":
            obj = ot.SocksTor(network=False, startup_timeout=2)
        else:
            obj = tor_control.TorNode(onion_seed=bytes(32), network=False, startup_timeout=2)
        err = None
        try:
            obj.start()
        except Exception as e:  # noqa: BLE001
            err = e
    finally:
        for p in reversed(patches):
            p.stop()
    return rec, err


class _Base:
    kind = None
    error_type = None

    @classmethod
    def setUpClass(cls):
        cls.rec, cls.err = _run_start(cls.kind)

    def test_creationflags(self):
        self.assertIn("creationflags", self.rec.kwargs)
        expected = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
        self.assertEqual(self.rec.kwargs["creationflags"], expected)

    @unittest.skipUnless(sys.platform == "win32", "CREATE_NO_WINDOW value is Windows-only")
    def test_creationflags_exact_windows_value(self):
        self.assertEqual(self.rec.kwargs["creationflags"], 0x08000000)

    def test_command_line_unchanged(self):
        self.assertEqual(len(self.rec.args), 3)
        self.assertEqual(self.rec.args[0], FAKE_TOR)
        self.assertEqual(self.rec.args[1], "-f")
        self.assertEqual(os.path.basename(self.rec.args[2]), "torrc")

    def test_output_stays_devnull(self):
        self.assertIs(self.rec.kwargs["stdout"], subprocess.DEVNULL)
        self.assertIs(self.rec.kwargs["stderr"], subprocess.DEVNULL)

    def test_error_has_no_torrc_content(self):
        self.assertIsInstance(self.err, self.error_type)
        text = str(self.err)
        self.assertNotIn("SocksPort", text)
        self.assertNotIn("DataDirectory", text)
        self.assertTrue(self.rec.torrc_text)
        for line in self.rec.torrc_text.splitlines():
            self.assertNotIn(line, text)


class SocksTorWindowTest(_Base, unittest.TestCase):
    kind = "socks"
    error_type = ot.TransportError


class TorNodeWindowTest(_Base, unittest.TestCase):
    kind = "node"
    error_type = tor_control.TorError


if __name__ == "__main__":
    unittest.main()
