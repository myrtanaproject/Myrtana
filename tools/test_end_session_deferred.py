"""Pre-audit I3: with wipe_on_query=False (the app setting) the end-session hook wipes only when the
session really ends (WM_ENDSESSION with wParam=TRUE), not on WM_QUERYENDSESSION. No Tk, no ctypes.
Run from tools: ..\\crypto\\v2\\.venv\\Scripts\\python.exe -B -m unittest test_end_session_deferred
"""

import ast
import os
import unittest

import win_shutdown as W

_HERE = os.path.dirname(os.path.abspath(__file__))


class DeferredWipe(unittest.TestCase):
    def hook(self):
        self.stops = []
        return W.EndSessionHook(lambda: self.stops.append(1),
                                wipe_on_query=W.WIPE_ON_QUERY_END_SESSION)

    def test_app_setting_defers(self):
        self.assertIs(W.WIPE_ON_QUERY_END_SESSION, False)

    def test_query_does_not_wipe_but_allows_end(self):
        h = self.hook()
        old = []
        self.assertEqual(h.dispatch(W.WM_QUERYENDSESSION, 0, 0, lambda: old.append(1) or 0), 1)
        self.assertEqual(self.stops, [])
        self.assertEqual(old, [1], "Tk still sees the message")

    def test_cancelled_session_end_does_not_wipe(self):
        h = self.hook()
        h.dispatch(W.WM_QUERYENDSESSION, 0, 0, lambda: 0)
        h.dispatch(W.WM_ENDSESSION, 0, 0, lambda: 0)     # wParam=FALSE: the shutdown was cancelled
        self.assertEqual(self.stops, [])
        self.assertFalse(h.done)

    def test_real_session_end_wipes_once(self):
        h = self.hook()
        h.dispatch(W.WM_QUERYENDSESSION, 0, 0, lambda: 0)
        self.assertEqual(h.dispatch(W.WM_ENDSESSION, 1, 0, lambda: 5), 5)
        h.dispatch(W.WM_ENDSESSION, 1, 0, lambda: 5)
        self.assertEqual(self.stops, [1])

    def test_cancel_then_real_end(self):
        h = self.hook()
        h.dispatch(W.WM_QUERYENDSESSION, 0, 0, lambda: 0)
        h.dispatch(W.WM_ENDSESSION, 0, 0, lambda: 0)
        self.assertEqual(self.stops, [])
        h.dispatch(W.WM_QUERYENDSESSION, 0, 0, lambda: 0)
        h.dispatch(W.WM_ENDSESSION, 1, 0, lambda: 0)
        self.assertEqual(self.stops, [1])

    def test_install_passes_setting(self):
        seen = {}
        stops = []
        ok = W.install(object(), lambda: stops.append(1), platform="win32",
                       get_hwnd=lambda r: 1, subclass=lambda h, d: seen.setdefault("d", d),
                       wipe_on_query=False)
        self.assertTrue(ok)
        W._installed.pop()
        seen["d"](W.WM_QUERYENDSESSION, 0, 0, lambda: 0)
        self.assertEqual(stops, [])
        seen["d"](W.WM_ENDSESSION, 1, 0, lambda: 0)
        self.assertEqual(stops, [1])

    def test_app_installs_with_deferred_setting(self):
        with open(os.path.join(_HERE, "myrtana_app.py"), encoding="utf-8") as f:
            tree = ast.parse(f.read())
        found = []
        for node in ast.walk(tree):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "install"
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id == "win_shutdown"):
                kws = {k.arg: ast.unparse(k.value) for k in node.keywords}
                found.append(kws.get("wipe_on_query"))
        self.assertEqual(found, ["win_shutdown.WIPE_ON_QUERY_END_SESSION"])


if __name__ == "__main__":
    unittest.main()
