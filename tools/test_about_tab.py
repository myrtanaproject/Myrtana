"""tests for the About tab pure functions (no Tk window is ever created)."""

import os
import re
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
V2_DIR = os.path.join(os.path.dirname(HERE), "crypto", "v2")
if V2_DIR not in sys.path:
    sys.path.insert(0, V2_DIR)

import ui_about as A  # noqa: E402

CYRILLIC = re.compile("[\u0410-\u044f\u0401\u0451]")
ERR = "Could not open the link."


class Recorder:
    def __init__(self, result=True, exc=None):
        self.result, self.exc, self.calls = result, exc, []

    def __call__(self, url):
        self.calls.append(url)
        if self.exc is not None:
            raise self.exc
        return self.result


class ConstantsTest(unittest.TestCase):
    def test_constants(self):
        self.assertEqual(A.SITE_URL, "https://myrtanaproject.blogspot.com/")
        self.assertEqual(A.CONTACT_EMAIL, "myrtanaproject@gmail.com")
        self.assertEqual(A.MAILTO_URL, "mailto:myrtanaproject@gmail.com")


class AboutLinesTest(unittest.TestCase):
    def test_contains_site_and_email(self):
        text = "\n".join(A.about_lines())
        self.assertIn(A.SITE_URL, text)
        self.assertIn(A.CONTACT_EMAIL, text)

    def test_no_node_data(self):
        lines = A.about_lines()
        text = "\n".join(lines)
        for bad in ("keys.sqlite", "myrtana.id", "\\"):
            self.assertNotIn(bad, text)
        low = text.lower()
        for word in ("password", "mnemonic"):
            self.assertNotIn(word, low)
        for line in lines:
            self.assertIsNone(re.search(r"\b[A-Za-z]:\\", line), line)

    def test_english_only(self):
        parts = list(A.about_lines()) + [
            A.APP_NAME, A.APP_VERSION, A.SITE_URL, A.CONTACT_EMAIL, A.MAILTO_URL,
            A.TAB_ABOUT, A.VERSION_FMT, A.CONTACTS_HEADER, A.SITE_LABEL,
            A.EMAIL_LABEL, A.ERR_OPEN_LINK]
        for p in parts:
            self.assertIsNone(CYRILLIC.search(p), p)


class OpenLinkTest(unittest.TestCase):
    def test_success(self):
        for url in (A.SITE_URL, A.MAILTO_URL):
            fake = Recorder(True)
            self.assertEqual(A.open_link(url, fake), (True, ""))
            self.assertEqual(fake.calls, [url])

    def test_exception_hides_message(self):
        fake = Recorder(exc=RuntimeError("secret-detail C:\\path\\x"))
        ok, text = A.open_link(A.SITE_URL, fake)
        self.assertEqual((ok, text), (False, ERR))
        self.assertNotIn("secret-detail", text)

    def test_opener_returns_false(self):
        self.assertEqual(A.open_link(A.SITE_URL, Recorder(False)), (False, ERR))

    def test_refuses_other_urls(self):
        fake = Recorder(True)
        ok, text = A.open_link("https://example.com/", fake)
        self.assertEqual(fake.calls, [])
        self.assertFalse(ok)
        self.assertEqual(text, A.ERR_OPEN_LINK)


class LogoTest(unittest.TestCase):
    def test_logo_path(self):
        p = A.load_logo_path()
        self.assertTrue(p.endswith(os.path.join("assets", "myrtana_icon_tg_256.png")), p)
        self.assertTrue(os.path.isfile(p))

    def test_logo_loadable(self):
        self.assertTrue(A.logo_loadable(A.LOGO_PATH))
        with tempfile.TemporaryDirectory() as d:
            self.assertFalse(A.logo_loadable(os.path.join(d, "missing.png")))
            txt = os.path.join(d, "fake.png")
            with open(txt, "w") as f:
                f.write("not a png at all")
            self.assertFalse(A.logo_loadable(txt))


class LicenseTest(unittest.TestCase):
    def test_license_url(self):
        self.assertEqual(A.LICENSE_URL, "https://www.gnu.org/licenses/agpl-3.0.html")

    def test_about_lines_license(self):
        lines = A.about_lines()
        self.assertIn("License: GNU Affero General Public License v3.0 (AGPL-3.0)", lines)
        self.assertEqual(A.LICENSE_LINE,
                         "License: GNU Affero General Public License v3.0 (AGPL-3.0)")
        self.assertIn(A.LICENSE_URL, "\n".join(lines))
        for line in lines:
            self.assertIsNone(CYRILLIC.search(line), line)

    def test_open_link_license(self):
        fake = Recorder(True)
        self.assertEqual(A.open_link(A.LICENSE_URL, fake), (True, ""))
        self.assertEqual(fake.calls, [A.LICENSE_URL])

    def test_open_link_other_url_refused(self):
        fake = Recorder(True)
        self.assertEqual(A.open_link("https://example.org/", fake), (False, ERR))
        self.assertEqual(fake.calls, [])

    def test_logo_subsample(self):
        self.assertEqual(A.LOGO_SUBSAMPLE, 3)


class FakeRoot:
    def __init__(self):
        self.calls = []

    def iconphoto(self, *args):
        self.calls.append(args)


class SetWindowIconTest(unittest.TestCase):
    def test_success(self):
        root = FakeRoot()
        seen = []

        def factory(path, r):
            seen.append((path, r))
            return "IMG"

        self.assertTrue(A.set_window_icon(root, A.LOGO_PATH, factory))
        self.assertEqual(len(root.calls), 1)
        self.assertIs(root.calls[0][0], True)
        self.assertEqual(root.calls[0][1], "IMG")
        self.assertEqual(root._myrtana_icon, "IMG")
        self.assertEqual(seen, [(A.LOGO_PATH, root)])

    def test_missing_file(self):
        root = FakeRoot()
        with tempfile.TemporaryDirectory() as d:
            self.assertFalse(A.set_window_icon(root, os.path.join(d, "missing.png")))
        self.assertEqual(root.calls, [])

    def test_factory_raises(self):
        root = FakeRoot()

        def factory(path, r):
            raise RuntimeError("secret-detail C:\\path\\x")

        result = A.set_window_icon(root, A.LOGO_PATH, factory)
        self.assertIs(result, False)
        self.assertNotIn("secret-detail", repr(result))
        self.assertEqual(root.calls, [])

    def test_default_path_uses_window_icon_path(self):
        root = FakeRoot()
        seen = []

        def factory(path, r):
            seen.append(path)
            return "IMG"

        self.assertTrue(A.set_window_icon(root, None, factory))
        self.assertEqual(seen, [A.window_icon_path()])
        self.assertTrue(seen[0].endswith(os.path.join("assets", "myrtana_icon_tg_256.png")))


class T152MultiIconTest(unittest.TestCase):
    NAMES = ("myrtana_icon_tg_16.png", "myrtana_icon_tg_32.png", "myrtana_icon_tg_256.png")

    @staticmethod
    def _factory(path, r):
        return ("IMG", os.path.basename(path))

    def test_window_icon_paths(self):
        paths = A.window_icon_paths()
        self.assertEqual(len(paths), 3)
        for p, name in zip(paths, self.NAMES):
            self.assertTrue(p.endswith(name), p)
            self.assertTrue(os.path.isfile(p), p)

    def test_multi_success(self):
        root = FakeRoot()
        paths = A.window_icon_paths()
        self.assertIs(A.set_window_icon(root, paths=paths, image_factory=self._factory), True)
        self.assertEqual(len(root.calls), 1)
        args = root.calls[0]
        self.assertIs(args[0], True)
        self.assertEqual(len(args) - 1, 3)
        expected = tuple(("IMG", n) for n in self.NAMES)
        self.assertEqual(tuple(args[1:]), expected)
        self.assertEqual(root._myrtana_icons, expected)

    def test_first_missing(self):
        root = FakeRoot()
        real = A.window_icon_paths()
        with tempfile.TemporaryDirectory() as d:
            paths = [os.path.join(d, "missing.png"), real[1], real[2]]
            self.assertIs(A.set_window_icon(root, paths=paths, image_factory=self._factory), True)
        self.assertEqual(len(root.calls), 1)
        self.assertEqual(tuple(root.calls[0][1:]), (("IMG", self.NAMES[1]), ("IMG", self.NAMES[2])))

    def test_all_missing(self):
        root = FakeRoot()
        with tempfile.TemporaryDirectory() as d:
            paths = [os.path.join(d, "a%d.png" % i) for i in range(3)]
            self.assertIs(A.set_window_icon(root, paths=paths, image_factory=self._factory), False)
        self.assertEqual(root.calls, [])

    def test_factory_raises_for_one(self):
        root = FakeRoot()
        real = A.window_icon_paths()

        def factory(path, r):
            if path == real[0]:
                raise RuntimeError("secret-detail C:\\path\\x")
            return ("IMG", os.path.basename(path))

        result = A.set_window_icon(root, paths=real, image_factory=factory)
        self.assertIs(result, True)
        self.assertNotIn("secret-detail", repr(result))
        self.assertEqual(tuple(root.calls[0][1:]), (("IMG", self.NAMES[1]), ("IMG", self.NAMES[2])))


if __name__ == "__main__":
    unittest.main()
