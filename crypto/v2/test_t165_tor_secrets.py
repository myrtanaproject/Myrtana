"""The onion key does not reach stem's TRACE log; TorNode erases its secrets in stop().
The key secrets are bytearrays erased in place; start() after stop() needs the seed again.

Without tor and without network. TorNode.publish runs through a real stem Controller (stem's
own send path, stem/socket.py send_message -> log.trace("Sent to tor: ...")) connected to a fake
control port on 127.0.0.1 that answers ADD_ONION with the expected ServiceID.

Not covered: a real tor process (the tor log itself is checked by nettest_*); the memory of the
process beyond the key buffers (the intermediate bytes of HKDF/SHA-512 are only unreferenced).

Run from crypto\\v2:  python -B -m unittest test_t165_tor_secrets -v
"""

import base64
import logging
import socket
import threading
import unittest

from stem.control import Controller
from stem.util import log as stem_log

import derive
import tor_control
from tor_control import TorError

SEED = bytes(range(64))
ONION_SEED = bytes(range(100, 132))


class _ListHandler(logging.Handler):
    def __init__(self):
        super().__init__(level=0)
        self.lines = []

    def emit(self, record):
        self.lines.append(record.getMessage())


class _FakeControlPort:
    """One connection; ADD_ONION -> ServiceID=<sid>, any other line -> 250 OK."""

    def __init__(self, service_id):
        self.service_id = service_id
        self.received = []
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(1)
        self.port = self.srv.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        try:
            conn, _ = self.srv.accept()
        except OSError:
            return
        with conn:
            f = conn.makefile("rb")
            for raw in f:
                line = raw.decode("ascii", "replace").rstrip("\r\n")
                self.received.append(line)
                if line.startswith("ADD_ONION"):
                    out = f"250-ServiceID={self.service_id}\r\n250 OK\r\n"
                else:
                    out = "250 OK\r\n"
                try:
                    conn.sendall(out.encode("ascii"))
                except OSError:
                    return

    def close(self):
        self.srv.close()
        self.thread.join(timeout=5)


class _StemCapture:
    """A level-0 handler on stem's logger and on the root logger (propagation); stem at TRACE."""

    def __enter__(self):
        self.logger = stem_log.get_logger()
        self.old_level = self.logger.level
        self.logger.setLevel(stem_log.logging_level(stem_log.TRACE))
        self.h_stem, self.h_root = _ListHandler(), _ListHandler()
        self.logger.addHandler(self.h_stem)
        logging.getLogger().addHandler(self.h_root)
        return self

    def text(self):
        return "\n".join(self.h_stem.lines + self.h_root.lines)

    def __exit__(self, *exc):
        self.logger.removeHandler(self.h_stem)
        logging.getLogger().removeHandler(self.h_root)
        self.logger.setLevel(self.old_level)
        return False


def _publish_through_stem(node):
    """node.publish() over a real stem Controller and the fake control port; then node.stop()."""
    sid = node._onion_address[: -len(".onion")]
    fake = _FakeControlPort(sid)
    try:
        node._ctl = Controller.from_port(address="127.0.0.1", port=fake.port)
        got = node.publish()
        node.stop()
    finally:
        fake.close()
    return got, fake.received


def _key_b64(keys):
    return base64.b64encode(keys.onion_expanded_secret).decode("ascii")


class StemTraceFilterTests(unittest.TestCase):
    def test_filter_installed_once_at_import(self):
        filters = [f for f in stem_log.get_logger().filters
                   if isinstance(f, tor_control._StemTraceFilter)]
        self.assertEqual(len(filters), 1)
        self.assertIs(tor_control.install_stem_trace_filter(), filters[0])
        self.assertEqual(len([f for f in stem_log.get_logger().filters
                              if isinstance(f, tor_control._StemTraceFilter)]), 1)

    def test_trace_dropped_other_levels_kept(self):
        with _StemCapture() as cap:
            stem_log.trace("t165-trace-line")
            stem_log.debug("t165-debug-line")
        self.assertNotIn("t165-trace-line", cap.text())
        self.assertIn("t165-debug-line", cap.text())

    def test_publish_key_not_in_stem_log(self):
        keys = derive.derive_from_master_seed(SEED)
        key = _key_b64(keys)
        node = tor_control.TorNode(SEED)
        with _StemCapture() as cap:
            got, received = _publish_through_stem(node)
        self.assertEqual(got, keys.onion_address[: -len(".onion")])
        # the key really was sent through stem (the test is not vacuous) ...
        self.assertTrue(any(key in line for line in received if line.startswith("ADD_ONION")))
        # ... and no record of stem (TRACE "Sent to tor" included) carries it
        self.assertNotIn(key, cap.text())
        self.assertNotIn("Sent to tor", cap.text())

    def test_publish_key_not_in_log_after_filters_reset(self):
        """publish() installs the filter again if someone cleared the filters of stem's logger."""
        logger = stem_log.get_logger()
        saved = list(logger.filters)
        for f in saved:
            logger.removeFilter(f)
        try:
            node = tor_control.TorNode(onion_seed=ONION_SEED)
            key = _key_b64(derive.derive_onion_keys(ONION_SEED))
            with _StemCapture() as cap:
                _publish_through_stem(node)
            self.assertNotIn(key, cap.text())
        finally:
            for f in list(logger.filters):
                logger.removeFilter(f)
            for f in saved:
                logger.addFilter(f)

    def test_control_without_filter_the_key_is_logged(self):
        """Control: without the filter stem 1.8 does log the command with the key at TRACE."""
        logger = stem_log.get_logger()
        saved = list(logger.filters)
        for f in saved:
            logger.removeFilter(f)
        orig = tor_control.install_stem_trace_filter
        tor_control.install_stem_trace_filter = lambda: None
        try:
            node = tor_control.TorNode(SEED)
            key = _key_b64(derive.derive_from_master_seed(SEED))
            with _StemCapture() as cap:
                _publish_through_stem(node)
            self.assertIn(key, cap.text())
        finally:
            tor_control.install_stem_trace_filter = orig
            for f in saved:
                logger.addFilter(f)


class StopDropsSecretsTests(unittest.TestCase):
    def _secrets(self, keys):
        out = [keys.onion_seed, keys.onion_expanded_secret]
        if hasattr(keys, "ik_seed"):
            out.append(keys.ik_seed)
        return out

    def _assert_no_secrets(self, node, secrets):
        self.assertIsNone(node._keys)
        for name, value in vars(node).items():
            for s in secrets:
                self.assertIsNot(value, s, name)
                if isinstance(value, (bytes, bytearray, str)):
                    self.assertNotIn(s if isinstance(value, (bytes, bytearray)) else
                                     base64.b64encode(s).decode("ascii"), value, name)

    def test_stop_without_start(self):
        for make, keys in ((lambda: tor_control.TorNode(SEED), derive.derive_from_master_seed(SEED)),
                           (lambda: tor_control.TorNode(onion_seed=ONION_SEED),
                            derive.derive_onion_keys(ONION_SEED))):
            node = make()
            self.assertIsNotNone(node._keys)
            node.stop()
            self._assert_no_secrets(node, self._secrets(keys))
            self.assertEqual(node._onion_address, keys.onion_address)

    def test_stop_after_publish(self):
        keys = derive.derive_from_master_seed(SEED)
        node = tor_control.TorNode(SEED)
        _publish_through_stem(node)
        self._assert_no_secrets(node, self._secrets(keys))
        self.assertEqual(node._onion_address, keys.onion_address)

    def test_stop_erases_buffers_in_place(self):
        """165b: stop() zeroes the bytearrays of the keys (not only drops the reference)."""
        for make, names in ((lambda: tor_control.TorNode(SEED),
                             ("ik_seed", "onion_seed", "onion_expanded_secret")),
                            (lambda: tor_control.TorNode(onion_seed=ONION_SEED),
                             ("onion_seed", "onion_expanded_secret"))):
            node = make()
            keys = node._keys
            bufs = [getattr(keys, n) for n in names]
            for b in bufs:
                self.assertIsInstance(b, bytearray)
                self.assertTrue(any(b))
            node.stop()
            self.assertTrue(keys.wiped)
            for b in bufs:
                self.assertEqual(bytes(b), bytes(len(b)))

    def test_stopped_node_without_seed_refuses_start_and_publish(self):
        """165b: start() without a seed after stop() — a clear TorError (the keys are erased)."""
        node = tor_control.TorNode(SEED)
        node.stop()
        with self.assertRaisesRegex(TorError, "erased.*master_seed= or onion_seed="):
            node.start()
        with self.assertRaises(TorError):
            node.publish()
        node.stop()  # a second stop is harmless

    def test_restart_with_seed_restores_keys(self):
        """165b: start(master_seed=/onion_seed=) after stop() restores the keys of the same address.

        tor_path is replaced by a stub that raises after the key check, so no tor is launched."""
        orig = tor_control.tor_path

        def _no_tor():
            raise TorError("t165b: tor is not launched in this test")
        tor_control.tor_path = _no_tor
        try:
            for make, kw, keys in (
                    (lambda: tor_control.TorNode(SEED), {"master_seed": SEED},
                     derive.derive_from_master_seed(SEED)),
                    (lambda: tor_control.TorNode(onion_seed=ONION_SEED), {"onion_seed": ONION_SEED},
                     derive.derive_onion_keys(ONION_SEED))):
                node = make()
                node.stop()
                self.assertIsNone(node._keys)
                with self.assertRaisesRegex(TorError, "not launched"):
                    node.start(**kw)          # passed the key check, stopped at tor_path
                self.assertIsNotNone(node._keys)
                self.assertEqual(node._keys, keys)
                self.assertEqual(node._onion_address, keys.onion_address)
                # publish over the fake control port works with the restored keys, stop erases again
                restored = node._keys
                got, received = _publish_through_stem(node)
                self.assertEqual(got, keys.onion_address[: -len(".onion")])
                self.assertTrue(any(_key_b64(keys) in line for line in received
                                    if line.startswith("ADD_ONION")))
                self.assertTrue(restored.wiped)
                self.assertIsNone(node._keys)
        finally:
            tor_control.tor_path = orig

    def test_restart_with_other_seed_refused(self):
        """165b: a seed of another address is refused; the node stays without keys."""
        node = tor_control.TorNode(SEED)
        node.stop()
        with self.assertRaisesRegex(TorError, "does not match"):
            node.start(onion_seed=ONION_SEED)
        self.assertIsNone(node._keys)
        with self.assertRaises(ValueError):
            node.start(onion_seed=bytes(31))
        self.assertIsNone(node._keys)

    def test_restart_does_not_keep_caller_seed(self):
        """165b: TorNode copies the seed; the caller may erase its own buffer right after start()."""
        orig = tor_control.tor_path
        tor_control.tor_path = lambda: (_ for _ in ()).throw(TorError("t165b"))
        try:
            node = tor_control.TorNode(onion_seed=ONION_SEED)
            node.stop()
            buf = bytearray(ONION_SEED)
            with self.assertRaises(TorError):
                node.start(onion_seed=buf)
            buf[:] = bytes(32)
            self.assertEqual(bytes(node._keys.onion_seed), ONION_SEED)
            for value in vars(node).values():
                self.assertIsNot(value, buf)
            node.stop()
        finally:
            tor_control.tor_path = orig


class DerivedKeysWipeTests(unittest.TestCase):
    """165b: DerivedKeys / OnionKeys — bytearray secrets, wipe()/close()/with."""

    def test_wipe_close_and_context(self):
        k = derive.derive_from_master_seed(SEED)
        self.assertFalse(k.wiped)
        pub, addr = k.onion_public, k.onion_address
        k.wipe()
        self.assertTrue(k.wiped)
        self.assertEqual((k.onion_public, k.onion_address), (pub, addr))  # public fields intact
        o = derive.derive_onion_keys(ONION_SEED)
        o.close()
        self.assertTrue(o.wiped)
        with derive.derive_onion_keys(ONION_SEED) as o2:
            self.assertFalse(o2.wiped)
        self.assertTrue(o2.wiped)

    def test_onion_keys_copy_caller_buffer(self):
        buf = bytearray(ONION_SEED)
        o = derive.derive_onion_keys(buf)
        self.assertIsNot(o.onion_seed, buf)
        o.wipe()
        self.assertEqual(bytes(buf), ONION_SEED)  # the caller's buffer is not touched


if __name__ == "__main__":
    unittest.main()
