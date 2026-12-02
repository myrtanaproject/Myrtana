"""Pre-audit L13: core_entry._write_atomic never overwrites a file that appears after the exists check.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -B -m unittest test_write_atomic_excl -v
"""

import os
import shutil
import tempfile
import unittest
from unittest import mock

import core_entry
import core_ipc


class WriteAtomicExclusive(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="myrt-l13-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.path = os.path.join(self.tmp, "contacts.bin")

    def code(self, fn):
        with self.assertRaises(core_ipc.CoreError) as cm:
            fn()
        return cm.exception.code

    def test_normal_write(self):
        core_entry._write_atomic(self.path, b"new data")
        with open(self.path, "rb") as f:
            self.assertEqual(f.read(), b"new data")
        self.assertEqual(os.listdir(self.tmp), ["contacts.bin"])

    def test_existing_file_refused(self):
        with open(self.path, "wb") as f:
            f.write(b"victim")
        self.assertEqual(self.code(lambda: core_entry._write_atomic(self.path, b"x")),
                         "FILE_EXISTS")
        with open(self.path, "rb") as f:
            self.assertEqual(f.read(), b"victim")

    def test_file_appearing_after_check_not_overwritten(self):
        """The exists check passes (the file is not there yet), then the file appears."""
        real_exists = os.path.exists

        def exists_then_create(p):
            result = real_exists(p)
            if os.path.normcase(p) == os.path.normcase(self.path):
                with open(self.path, "wb") as f:
                    f.write(b"appeared later")
            return result

        with mock.patch.object(core_entry.os.path, "exists", side_effect=exists_then_create):
            self.assertEqual(self.code(lambda: core_entry._write_atomic(self.path, b"x")),
                             "FILE_EXISTS")
        with open(self.path, "rb") as f:
            self.assertEqual(f.read(), b"appeared later")
        self.assertEqual(os.listdir(self.tmp), ["contacts.bin"], "no temporary file left")

    def test_failure_removes_placeholder_and_temp(self):
        with mock.patch("os.replace", side_effect=OSError("boom")):
            self.assertEqual(self.code(lambda: core_entry._write_atomic(self.path, b"x")),
                             "FILE_ERROR")
        self.assertEqual(os.listdir(self.tmp), [])

    def test_failure_keeps_foreign_file_in_place_of_placeholder(self):
        """If the placeholder was replaced by someone else's file, the cleanup does not remove it."""
        def replace_then_fail(src, dst):
            os.remove(dst)
            with open(dst, "wb") as f:
                f.write(b"foreign")
            raise OSError("boom")

        with mock.patch("os.replace", side_effect=replace_then_fail):
            self.assertEqual(self.code(lambda: core_entry._write_atomic(self.path, b"x")),
                             "FILE_ERROR")
        with open(self.path, "rb") as f:
            self.assertEqual(f.read(), b"foreign")


if __name__ == "__main__":
    unittest.main()
