"""Tests for new Telegram-style logo and icon set."""
import os
import re
import struct
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "crypto", "v2"))

import ui_about  # noqa: E402

ASSETS = os.path.join(ROOT, "assets")
SPEC = os.path.join(ROOT, "build", "installer", "myrtana.spec")
ISS = os.path.join(ROOT, "build", "installer", "MyrtanaSetup.iss")
ABOUT = os.path.join(ROOT, "crypto", "v2", "ui_about.py")
APP = os.path.join(ROOT, "tools", "myrtana_app.py")


def read_text(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


class T162Icons(unittest.TestCase):
    def test_1_new_files_exist(self):
        for name in ("myrtana_logo_tg.svg", "myrtana_icon_tg_256.png",
                     "myrtana_icon_tg_48.png", "myrtana_icon_tg_32.png",
                     "myrtana_icon_tg_16.png", "myrtana_tg.ico"):
            self.assertTrue(os.path.isfile(os.path.join(ASSETS, name)), name)

    def test_2_ico_sizes(self):
        with open(os.path.join(ASSETS, "myrtana_tg.ico"), "rb") as fh:
            data = fh.read()
        reserved, kind, count = struct.unpack("<HHH", data[:6])
        self.assertEqual((reserved, kind), (0, 1))
        widths = set()
        for i in range(count):
            width = data[6 + 16 * i]
            widths.add(256 if width == 0 else width)
        self.assertEqual(widths, {16, 32, 48, 256})

    def test_3_ui_about_constants(self):
        self.assertTrue(ui_about.LOGO_PATH.endswith(
            os.path.join("assets", "myrtana_icon_tg_256.png")))
        self.assertEqual(ui_about.WINDOW_ICON_FILES,
                         ("myrtana_icon_tg_16.png", "myrtana_icon_tg_32.png",
                          "myrtana_icon_tg_256.png"))

    def test_4_old_names_not_in_live_code(self):
        old = ("myrtana_icon_16.png", "myrtana_icon_32.png",
               "myrtana_icon_256.png", "myrtana.ico", "logo_myrtana_navy.svg")
        for path in (ABOUT, APP, SPEC, ISS):
            text = read_text(path)
            for name in old:
                self.assertNotIn(name, text, "%s in %s" % (name, path))

    def test_6_iss_icon_entries(self):
        text = read_text(ISS)
        self.assertIn('IconFilename: "{app}\\myrtana_tg.ico"', text)
        self.assertRegex(text, r'Source:\s*"\.\.\\\.\.\\assets\\myrtana_tg\.ico"')

    def test_7_readme_first_line(self):
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8-sig") as fh:
            first = fh.readline().rstrip("\r\n")
        self.assertEqual(first, "![Myrtana](assets/myrtana_logo_tg.svg)")

    def test_8_spec_and_iss_reference_existing_files(self):
        pattern = re.compile(r"myrtana_[A-Za-z0-9_]+\.(?:png|ico|svg)")
        for path in (SPEC, ISS):
            names = set(pattern.findall(read_text(path)))
            names = {m.group(0) for m in pattern.finditer(read_text(path))}
            self.assertTrue(names, path)
            for name in names:
                self.assertTrue(os.path.isfile(os.path.join(ASSETS, name)),
                                "%s referenced in %s is missing" % (name, path))


if __name__ == "__main__":
    unittest.main()
