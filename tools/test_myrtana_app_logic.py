r""" tests: tools\myrtana_app.py pure logic (no window, no real core, no Tk root).

Run from tools:  ..\crypto\v2\.venv\Scripts\python.exe -m unittest test_myrtana_app_logic
"""

import os
import re
import threading
import time
import unittest

import myrtana_app as A

CYRILLIC = re.compile("[\u0410-\u044f\u0401\u0451]")


class FakeClient:
    def __init__(self):
        self.entered = 0
        self.exited = 0

    def __enter__(self):
        self.entered += 1
        return self

    def __exit__(self, *a):
        self.exited += 1
        return False

    def call(self, name, **kw):
        return name


class FakeCore:
    def __init__(self, log=None):
        self._alive = True
        self.stops = []
        self.log = log

    def alive(self):
        return self._alive

    def stop(self, client=None):
        self.stops.append(client)
        self._alive = False
        if self.log is not None:
            self.log.append("core_stop")


class Env:
    def __init__(self, log=None):
        self.log = log
        self.cores = []
        self.clients = []
        self.spawn_args = []

    def spawn(self, pipe, path):
        self.spawn_args.append((pipe, path))
        c = FakeCore(self.log)
        self.cores.append(c)
        return c

    def client_factory(self, pipe):
        c = FakeClient()
        self.clients.append(c)
        return c


class FakeState:
    def __init__(self, is_open):
        self._open = is_open

    def is_open(self):
        return self._open


class FakeNodePanel:
    def __init__(self, is_open=False):
        self._open = is_open

    def is_open(self):
        return self._open


class FakeRecovery:
    def __init__(self):
        self.updates = []

    def update(self, node_open):
        self.updates.append(node_open)


def make_chat(screens=None):
    made = []
    placeholders = []

    class Label:
        def __init__(self, text):
            self.text = text
            self.destroyed = False

        def destroy(self):
            self.destroyed = True

    def make_ph(parent, text):
        lab = Label(text)
        placeholders.append(lab)
        return lab

    class Screen:
        def __init__(self, client):
            self.client = client
            self.closed = 0

        def close(self):
            self.closed += 1

        def refresh(self):
            pass

    def make_screen(parent, client):
        s = Screen(client)
        made.append(s)
        return s

    chat = A.ChatTab(None, make_screen=make_screen, make_placeholder=make_ph)
    return chat, made, placeholders


def make_app(session, node_open, chat):
    """App without Tk: App.__new__ + fakes for the attributes sync/close_chat use."""
    app = A.App.__new__(A.App)
    app._session = session
    app._store_client = None
    app.node_panel = FakeNodePanel(node_open)
    app.chat = chat
    app.recovery = FakeRecovery()
    return app


class T145(unittest.TestCase):
    def test_01_module_imports(self):
        self.assertTrue(hasattr(A, "App"))
        self.assertTrue(hasattr(A, "main"))
        self.assertTrue(hasattr(A, "AppCoreSession"))

    def test_02_parse_args(self):
        pipe, store = A.parse_args([])
        self.assertIsNone(store)
        self.assertIn(str(os.getpid()), pipe)
        self.assertEqual(pipe, A.default_pipe())
        pipe, store = A.parse_args(["--store", "rel_store.sqlite"])
        self.assertEqual(store, "rel_store.sqlite")
        self.assertIn(str(os.getpid()), pipe)
        pipe, store = A.parse_args(["--pipe", "mypipe", "--store", "x.sqlite"])
        self.assertEqual(pipe, "mypipe")
        pipe, store = A.parse_args(["--pipe", "mypipe"])
        self.assertEqual((pipe, store), ("mypipe", None))
        self.assertIsNone(A.parse_args(["--bogus"]))
        self.assertIsNone(A.parse_args(["--pipe", "bad name!"]))

    def test_02b_store_path_absolute(self):
        # Spec says store mode gets the absolute path. parse_args returns the path as given;
        # check where (if anywhere) the path is made absolute.
        pipe, store = A.parse_args(["--store", "rel_store.sqlite"])
        if os.path.isabs(store):
            return
        import inspect
        src = inspect.getsource(A.run_store_mode) + inspect.getsource(A.main)
        self.assertIn("abspath", src, "store path is never made absolute")

    def test_03_one_connection_per_path(self):
        env = Env()
        s = A.AppCoreSession("p1", env.client_factory, env.spawn)
        path = os.path.abspath("node_a.sqlite")
        c1 = s.connect(path)
        c2 = s.connect(path)
        self.assertIs(c1, c2)
        self.assertIs(s.client, c1)
        self.assertEqual(len(env.spawn_args), 1)
        self.assertEqual(s.connections, 1)
        self.assertEqual(len(env.clients), 1)
        s.stop()
        self.assertIsNone(s.client)

    def test_04_chat_no_node(self):
        env = Env()
        s = A.AppCoreSession("p1", env.client_factory, env.spawn)
        chat, screens, phs = make_chat()
        app = make_app(s, False, chat)
        app.sync()
        self.assertEqual(A.MSG_OPEN_NODE_FIRST, "Open a node first.")
        self.assertEqual(A.chat_status_text(False), "Open a node first.")
        self.assertEqual(phs[-1].text, "Open a node first.")
        self.assertEqual(screens, [])
        self.assertIsNone(chat.client)
        self.assertEqual(env.clients, [])
        self.assertEqual(env.spawn_args, [])

    def test_05_chat_gets_shared_client(self):
        env = Env()
        s = A.AppCoreSession("p1", env.client_factory, env.spawn)
        shared = s.connect(os.path.abspath("n.sqlite"))
        chat, screens, phs = make_chat()
        app = make_app(s, False, chat)
        app.sync()
        self.assertIsNone(chat.client)
        app.node_panel._open = True
        app.sync()
        self.assertIs(chat.client, shared)
        self.assertIs(screens[-1].client, shared)
        self.assertTrue(phs[-1].destroyed)
        self.assertEqual(app.recovery.updates, [False, True])
        app.node_panel._open = False
        app.sync()
        self.assertIsNone(chat.client)
        self.assertEqual(screens[-1].closed, 1)
        self.assertEqual(phs[-1].text, "Open a node first.")

    def test_06_close_chat_before_core_stop(self):
        log = []
        env = Env(log)
        s = A.AppCoreSession("p1", env.client_factory, env.spawn,
                             before_stop=lambda: log.append("close_chat"))
        s.connect(os.path.abspath("n.sqlite"))
        s.stop()
        self.assertEqual(log, ["close_chat", "core_stop"])
        # wired through the real App.close_chat
        log2 = []
        env2 = Env(log2)
        s2 = A.AppCoreSession("p2", env2.client_factory, env2.spawn)
        chat, screens, _ = make_chat()
        app = make_app(s2, True, chat)
        s2.before_stop = app.close_chat
        app.sync()
        screens_before = len(screens)
        s2.connect(os.path.abspath("m.sqlite"))
        app.sync()
        self.assertEqual(len(screens), screens_before + 1)
        scr = screens[-1]
        orig = scr.close
        scr.close = lambda: (log2.append("chat_closed"), orig())
        s2.stop()
        self.assertEqual(log2, ["chat_closed", "core_stop"])
        self.assertIsNone(chat.client)

    def test_07_shared_client_lock(self):
        # Actual behavior (ui_chat.SharedClient.call): the call holds a lock for the whole
        # request, so a second caller WAITS (no timeout) and then runs after the first;
        # calls are serialized, never interleaved. nowait().call refuses with CoreBusy.
        events = []

        class Slow:
            def call(self, name, **kw):
                events.append(("start", name))
                time.sleep(0.2)
                events.append(("end", name))
                return name + "-ok"

        shared = A.ui_chat.SharedClient(Slow())
        results = {}

        def run(name):
            results[name] = shared.call(name)

        t1 = threading.Thread(target=run, args=("one",))
        t1.start()
        time.sleep(0.05)
        with self.assertRaises(A.ui_chat.CoreBusy):
            shared.nowait().call("busy")
        t2 = threading.Thread(target=run, args=("two",))
        t2.start()
        t1.join(5)
        t2.join(5)
        self.assertEqual(results, {"one": "one-ok", "two": "two-ok"})
        self.assertEqual(events, [("start", "one"), ("end", "one"),
                                  ("start", "two"), ("end", "two")])

    def test_07b_stop_waits_for_running_call(self):
        # _stop_with_shared waits up to STOP_WAIT_S for the lock, then stops anyway.
        shared = A.ui_chat.SharedClient(FakeClient())
        stopped = []
        old = A.STOP_WAIT_S
        A.STOP_WAIT_S = 0.1
        try:
            shared._lock.acquire()
            t0 = time.monotonic()
            A._stop_with_shared(shared, lambda: stopped.append(1))
            self.assertGreaterEqual(time.monotonic() - t0, 0.08)
            self.assertEqual(stopped, [1])
        finally:
            A.STOP_WAIT_S = old
            shared._lock.release()

    def test_08_constants_english(self):
        checked = 0
        for name in dir(A):
            if not (name.isupper() and not name.startswith("_")):
                continue
            val = getattr(A, name)
            if isinstance(val, str):
                checked += 1
                self.assertIsNone(CYRILLIC.search(val), name)
        self.assertGreater(checked, 10)

    def test_09_stop_wait_is_five_seconds(self):
        # Wait for a running chat request up to 5 s, not 2 s.
        self.assertEqual(A.STOP_WAIT_S, 5.0)


if __name__ == "__main__":
    unittest.main()
