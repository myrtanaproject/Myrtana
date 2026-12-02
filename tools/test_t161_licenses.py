"""Tests: third-party licence file and the key store ACL helper."""
import ast
import logging
import os
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
LIC = os.path.join(ROOT, "build", "installer", "THIRD_PARTY_LICENSES.txt")
V2 = os.path.join(ROOT, "crypto", "v2")
STORAGE = os.path.join(V2, "storage.py")


def _read(path):
    with open(path, "rb") as f:
        return f.read()


def _text():
    return _read(LIC).decode("utf-8")


class LicenseFileTests(unittest.TestCase):
    def test_source_file_exists_and_is_not_empty(self):
        self.assertTrue(os.path.isfile(LIC))
        self.assertGreater(os.path.getsize(LIC), 0)
        self.assertIn("Permission is hereby granted", _text())

    def test_components_named(self):
        low = _text().lower()
        for name in ("cryptography", "argon2", "stem", "tcl", "tk",
                     "openssl", "tor", "lyrebird", "python"):
            with self.subTest(component=name):
                self.assertIn(name.lower(), low)

    def test_licence_texts_present(self):
        text = _text()
        for needle in ("GNU Lesser General Public License", "Apache License",
                       "Permission is hereby granted"):
            with self.subTest(needle=needle):
                self.assertIn(needle, text)

    def test_header_has_no_cyrillic(self):
        lines = _text().splitlines()[:30]
        bad = [i + 1 for i, ln in enumerate(lines) if re.search("[\u0400-\u04ff]", ln)]
        self.assertEqual(bad, [], "Cyrillic in header lines")
        # Informational: report Cyrillic anywhere else in the file.
        rest = [i + 1 for i, ln in enumerate(_text().splitlines())
                if re.search("[\u0400-\u04ff]", ln)]
        if rest:
            print("NOTE: Cyrillic found in licence file lines:", rest[:10])


class AclHelperTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tree = ast.parse(_read(STORAGE).decode("utf-8"))

    def test_ast_helper_defined_and_called_by_create(self):
        funcs = {n.name: n for n in ast.walk(self.tree)
                 if isinstance(n, ast.FunctionDef)}
        self.assertIn("_restrict_to_current_user", funcs)
        cls = next(n for n in ast.walk(self.tree)
                   if isinstance(n, ast.ClassDef) and n.name == "KeyStore")
        create = next(n for n in cls.body
                      if isinstance(n, ast.FunctionDef) and n.name == "create")
        called = [c.func.id for c in ast.walk(create)
                  if isinstance(c, ast.Call) and isinstance(c.func, ast.Name)]
        self.assertIn("_restrict_to_current_user", called)

    @staticmethod
    def _storage():
        if V2 not in sys.path:
            sys.path.insert(0, V2)
        import storage
        return storage

    @unittest.skipUnless(sys.platform == "win32", "icacls is Windows only")
    def test_acl_restricted_to_current_user(self):
        storage = self._storage()
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "f.bin")
            with open(p, "wb") as f:
                f.write(b"x")
            self.assertTrue(storage._restrict_to_current_user(p))
            out = subprocess.run(["icacls", p], capture_output=True, text=True,
                                 errors="replace").stdout
        self.assertNotIn("everyone", out.lower())
        self.assertNotIn("builtin\\users", out.lower())
        self.assertIn(os.environ["USERNAME"].lower(), out.lower())

    @unittest.skipUnless(sys.platform == "win32", "ACL helper is Windows only")
    def test_helper_survives_missing_icacls(self):
        storage = self._storage()
        secret = os.path.join(tempfile.gettempdir(), "t161_secret_name.bin")
        storage._current_user_sid.cache_clear()
        try:
            with mock.patch.object(storage.subprocess, "run",
                                   side_effect=FileNotFoundError("boom-text")):
                with self.assertLogs("myrtana.protocol", level=logging.WARNING) as cm:
                    result = storage._restrict_to_current_user(secret)
        finally:
            storage._current_user_sid.cache_clear()
        self.assertFalse(result)
        joined = "\n".join(cm.output)
        self.assertNotIn("t161_secret_name", joined)
        self.assertNotIn("boom-text", joined)
        self.assertNotIn("FileNotFoundError", joined)


if __name__ == "__main__":
    unittest.main()
