"""Pre-audit L10: the tor executable is searched only in absolute PATH directories, never in the
current directory. No Tor is started: only temporary files are created.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -B -m unittest test_tor_path_search -v
"""

import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

import tor_control


class TorPathSearch(unittest.TestCase):
    def setUp(self):
        self.base = tempfile.mkdtemp(prefix="myrt-l10-")
        self.addCleanup(shutil.rmtree, self.base, True)
        self.cwd = os.path.join(self.base, "cwd")
        self.bin = os.path.join(self.base, "bin")
        os.makedirs(self.cwd)
        os.makedirs(self.bin)
        old = os.getcwd()
        os.chdir(self.cwd)
        self.addCleanup(os.chdir, old)
        self.exe = "tor.exe" if sys.platform == "win32" else "tor"

    def touch(self, folder):
        p = os.path.join(folder, self.exe)
        with open(p, "wb") as f:
            f.write(b"not a real tor")
        if sys.platform != "win32":
            os.chmod(p, 0o700)
        return p

    def env(self, path):
        e = {"PATH": path}
        if sys.platform == "win32":
            e["PATHEXT"] = ".COM;.EXE"
        return e

    def test_tor_in_current_directory_not_chosen(self):
        self.touch(self.cwd)
        self.assertIsNone(tor_control.find_in_path("tor", self.env(self.bin)))

    def test_relative_path_entries_skipped(self):
        self.touch(self.cwd)
        for entry in (".", "", "cwd", os.path.join("..", "cwd")):
            self.assertIsNone(tor_control.find_in_path("tor", self.env(entry)), entry)

    def test_absolute_path_entry_found(self):
        expected = self.touch(self.bin)
        self.touch(self.cwd)
        got = tor_control.find_in_path("tor", self.env(os.pathsep.join([".", self.bin])))
        self.assertEqual(os.path.normcase(got), os.path.normcase(expected))

    def test_name_with_directory_not_searched(self):
        self.touch(self.cwd)
        self.assertIsNone(tor_control.find_in_path(os.path.join(".", "tor"), self.env(self.bin)))

    def test_tor_path_uses_absolute_search(self):
        self.touch(self.cwd)
        with mock.patch.dict(os.environ, self.env(self.bin), clear=False), \
                mock.patch.dict(os.environ, {tor_control.ENV_TOR_PATH: ""}):
            with self.assertRaises(tor_control.TorError):
                tor_control.tor_path()
        expected = self.touch(self.bin)
        with mock.patch.dict(os.environ, self.env(self.bin), clear=False), \
                mock.patch.dict(os.environ, {tor_control.ENV_TOR_PATH: ""}):
            self.assertEqual(os.path.normcase(tor_control.tor_path()), os.path.normcase(expected))

    @unittest.skipUnless(sys.platform == "win32", "Windows only")
    def test_default_pathext(self):
        expected = self.touch(self.bin)
        got = tor_control.find_in_path("tor", {"PATH": self.bin}, platform="win32")
        self.assertEqual(os.path.normcase(got), os.path.normcase(expected))


if __name__ == "__main__":
    unittest.main()
