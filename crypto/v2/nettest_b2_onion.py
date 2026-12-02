"""Tests of the transport onion_transport (frames, the listener, SOCKS5, integration with Tor).

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest nettest_b2_onion -v
Class B (real Tor) runs only when MYRTANA_TOR_PATH is set and the Tor network is available:
  $env:MYRTANA_TOR_PATH='C:\\...\\tor.exe'; .venv\\Scripts\\python.exe -m unittest nettest_b2_onion -v
Classes A: without Tor and without an external network, only 127.0.0.1. The .onion addresses, keys and IKs are not written
to the log or to the texts; the address in the A tests is synthetic (not tied to any key).
the non-Tor classes A1..A13 and B0_FreshOnionKeys were moved to
test_b2_onion_local.py (the full suite). This module keeps the real-Tor class and the shared helpers.
"""

import hashlib
import logging
import os
import re
import socket
import struct
import threading
import time
import unittest

import onion_transport as ot
import wire

_B32_56 = re.compile(r"[a-z2-7]{56}")

REQ = bytes([wire.VER, wire.T_REQ_CONTACT]) + b"\x11" * (wire.REQ_CONTACT_LEN - 2)
RES = bytes([wire.VER, wire.T_RES_CONTACT]) + b"\x22" * (wire.RES_CONTACT_LEN - 2)


# ===================================================================== B. with the real Tor

TOR_PATH = os.environ.get("MYRTANA_TOR_PATH", "").strip()
# SEED_B was removed: B_TorIntegration.setUpClass takes a fresh os.urandom(32) on each run.


class _Peer:
    """The profile of a node for the scenario DATA_ENVELOPE/ACK (after the pattern of Peer in nettest_b2_pkgE_integration)."""

    def __init__(self, name, master_seed, workdir):
        import derive
        import ed25519_lib
        import epoch_send
        import link
        import protocol_a as pa
        import protocol_b1b as pb
        import storage
        keys = derive.derive_from_master_seed(master_seed)
        self._ed = ed25519_lib
        self._ik_seed = keys.ik_seed
        self.ik = keys.ik_public
        self.store = storage.KeyStore.create(
            os.path.join(workdir, name + ".sqlite"), os.urandom(24).hex())
        self.node = pa.ProtocolA(self.store, self.ik, ack_signer=self.sign)
        self.bob = pb.BobIssuer(self.node, self.store, self._ik_seed)
        self.link = link.Link(node=self.node, store=self.store, bob=self.bob,
                              confirm_tofu=lambda ik, sn: True)  # a simulated confirmation by the user (17.5)
        self.sender = epoch_send.EpochSender(self.store, self.ik, self.sign)
        self.clock = 0

    def sign(self, message):
        return self._ed.sign(self._ik_seed, message)


def _enum_label(v):
    return getattr(v, "name", None) or str(v)


class _Peer2Scenario:
    """Alice and Bob (two profiles), the contact is established, the envelope is assembled; Bob listens on the onion.

    Threads — as in the production program: sqlite3 forbids using a connection outside the thread
    where it was created (check_same_thread). OnionListener runs route in its owning
    thread (onion-owner), therefore OnionListener(self.route_bob) is created first, then
    Bob (_Peer with KeyStore/Link/BobIssuer), and all other access to his store — through
    listener.run_owner; the store is closed through listener.stop(finalize=...).
    The test has no executor of its own. Alice and her connection — in the main thread.
"""

    T0 = 1_794_700_000_000
    MIN = 60_000

    def __init__(self):
        # a random onion key on each run: a repeated
        # publication of the same address by another Tor process breaks the client's connection.
        # The keys are per instance (not per class): the scenario is created in several tests of one process;
        # the instance attributes override any class values of the subclasses.
        self.MASTER_A = os.urandom(64)
        self.MASTER_B = os.urandom(64)
        self.workdir = None
        self.alice = self.bob = None
        self.tor = self.listener = None
        self.addr = None
        self.decisions = []
        # (action.name, reason.name, ack?) one per call of route; on an exception
        # ("EXCEPTION", "Type: the cleaned text up to 200 characters", False).
        self.bob_decisions = []
        self.env = None
        self.text = None
        self.msg_id = None
        self.bob_thread_ids = set()  # the identifiers of the threads where Bob's link.route was executed

    def route_bob(self, packet):
        """The handler of the listener; OnionListener calls it in its owning thread."""
        self.bob_thread_ids.add(threading.get_ident())
        try:
            d = self.bob.link.route(packet, self.bob.clock)
        except Exception as e:  # noqa: BLE001
            self.bob_decisions.append(
                ("EXCEPTION", "%s: %s" % (type(e).__name__, _scrub_text(e)), False))
            raise
        self.decisions.append(d)
        ack = None if d is None else getattr(d, "ack", None)
        self.bob_decisions.append((
            "None" if d is None else _enum_label(getattr(d, "action", None)),
            "None" if d is None else _enum_label(getattr(d, "reason", None)),
            ack is not None))
        return ack

    def setup(self, tor_control):
        self.setup_peers()
        self.tor = tor_control.TorNode(self.MASTER_B, network=True)
        self.tor.start()
        self.listener.start()
        self.addr = self.listener.publish(self.tor)

    def setup_peers(self):
        """The listener, the profiles, the contact and the envelope without Tor.

        First OnionListener(self.route_bob), then Bob — in its owning thread
        (listener.run_owner), where route will be called afterwards.
"""
        import tempfile
        import protocol_a as pa
        self.listener = ot.OnionListener(self.route_bob)
        self.workdir = tempfile.mkdtemp(prefix="myrt_b2o_")
        self.alice = _Peer("alice", self.MASTER_A, self.workdir)
        self.bob = self.listener.run_owner(_Peer, "bob", self.MASTER_B, self.workdir)
        self._contact(pa)
        # The envelope: the first in the epoch (IS_EPOCH_INIT), Alice's clock t0+3 min.
        self.alice.clock = self.T0 + 3 * self.MIN
        self.msg_id = hashlib.sha256(b"b2onion-msg").digest()[:16]
        self.text = "MYRTANA-B2ONION-PLAINTEXT-open-text".encode("utf-8")
        self.alice.node.add_outbound(self.msg_id, self.bob.ik, self.alice.clock)
        self.env = self.alice.sender.send(self.bob.ik, self.msg_id, self.alice.clock, self.text)
        self.bob.clock = self.alice.clock + 1000

    def _contact(self, pa):
        import storage
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        a, b = self.alice, self.bob
        nonce = hashlib.sha256(b"b2onion-req-contact").digest()
        a.clock = self.T0
        a.node.open_request(pa.KIND_REQ_CONTACT, nonce, None, a.clock)
        sig = a.sign(wire.signed_req_contact(a.ik, a.clock, nonce))
        req = (bytes([wire.VER, wire.T_REQ_CONTACT]) + a.ik + a.clock.to_bytes(8, "big")
               + nonce + sig)
        b.clock = self.T0 + self.MIN

        def bob_side():
            # All access to Bob's store — in the owning thread of the listener.
            b.link.route(req, b.clock)                      # Bob's buffer, there is no reply
            parsed = wire.parse_req_contact(req)
            b.link.pending.remove(parsed.nonce_a)           # "accept" by Bob
            entries, taken = [], set()
            while len(entries) < wire.KEY_COUNT:
                key_id = os.urandom(4)
                if key_id in taken:
                    continue
                taken.add(key_id)
                priv = X25519PrivateKey.generate()
                entries.append((key_id, priv.private_bytes_raw(),
                                priv.public_key().public_bytes_raw()))
            keys = b"".join(k + pub for k, _raw, pub in entries)
            rsig = b.sign(wire.signed_res_contact(a.ik, b.ik, nonce, keys))
            with b.store.transaction():
                for key_id, raw, _pub in entries:
                    b.store.put_prekey(a.ik, key_id, raw, storage.STATUS_ACTIVE)
            return (bytes([wire.VER, wire.T_RES_CONTACT]) + b.ik + nonce
                    + bytes([wire.KEY_COUNT]) + keys + rsig)

        res = self.listener.run_owner(bob_side)
        a.clock = self.T0 + 2 * self.MIN
        d = a.link.route(res, a.clock)
        pool = [(d.packet.keys[i:i + 4], d.packet.keys[i + 4:i + 36])
                for i in range(0, wire.KEYS_LEN, 36)]
        with a.store.transaction():
            a.store.alice_store_pool(d.packet.ik_b, d.packet.nonce_a, pool, a.clock)

    def wait_boot(self, timeout):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if "Bootstrapped 100%" in self.tor.log_text():
                return True
            time.sleep(0.5)
        return False

    def close(self):
        import shutil
        # The listener: stop of the reception, closing of Bob's store in the owning thread
        # (finalize), stop of the owning thread — before rmtree, otherwise the database file is busy.
        try:
            if self.listener:
                self.listener.stop(finalize=self.bob.store.close if self.bob else None)
        except Exception:  # noqa: BLE001
            pass
        try:
            if self.tor:
                self.tor.stop()
        except Exception:  # noqa: BLE001
            pass
        try:
            if self.alice:
                self.alice.store.close()
        except Exception:  # noqa: BLE001
            pass
        if self.workdir:
            shutil.rmtree(self.workdir, ignore_errors=True)


_LOG_TAIL_LINES = 40
_LOG_LINE_MAX = 200
_SENSITIVE_RE = re.compile(r"\.onion|[a-z2-7]{56}|[0-9A-Fa-f]{40}", re.IGNORECASE)


def _scrubbed_log(tor, what="node"):
    """The cleaned tail of the Tor log (TorNode or SocksTor) for a message (without addresses/bridges/IKs).

    scrub_log with the bridges from the environment (in memory only); then a control check
    by a regular expression: if sensitive values remain, only the number of lines is printed.
    The tail: the last 40 lines, each up to 200 characters.
"""
    import tor_bridges
    if tor is None:
        return "client not created" if what == "client" else "node not created"
    try:
        text = tor.log_text()
    except Exception:  # noqa: BLE001
        return "log %s is unavailable" % what
    bridges = tor_bridges.parse_bridges(os.environ.get(tor_bridges.ENV_BRIDGES, ""))
    text = tor_bridges.scrub_log(text, bridges)
    lines = text.splitlines()
    if _SENSITIVE_RE.search(text):
        return "log not printed (sensitive values remained), lines: %d" % len(lines)
    tail = [ln[:_LOG_LINE_MAX] for ln in lines[-_LOG_TAIL_LINES:]]
    return "\n".join(tail) if tail else "log is empty"


def _scrubbed_node_log(tor):
    return _scrubbed_log(tor, "node")


def _scrubbed_client_log(tor):
    return _scrubbed_log(tor, "client")


def _scrub_text(text):
    """Clean a short string (an error text) with the same scrub_log."""
    import tor_bridges
    bridges = tor_bridges.parse_bridges(os.environ.get(tor_bridges.ENV_BRIDGES, ""))
    out = tor_bridges.scrub_log(str(text), bridges)
    if _SENSITIVE_RE.search(out):
        return "[hidden]"
    return out[:_LOG_LINE_MAX]


def _hs_summary(events):
    """The summary of HS_DESC: {action[:reason]: count}. None = the subscription is impossible."""
    if events is None:
        return "client events unavailable"
    seen_ev = {}
    for a, r in events:
        k = a + (":" + r if r else "")
        seen_ev[k] = seen_ev.get(k, 0) + 1
    return seen_ev or "no"


@unittest.skipUnless(TOR_PATH, "MYRTANA_TOR_PATH is not set: tests with a real Tor are skipped")
class B_TorIntegration(unittest.TestCase):
    RETRY_PAUSE = 15        # the pause between the repeats of the sending, s
    DELIVERY_WINDOW = 180   # the common period for the delivery (the publication of the descriptor), s
    BOOT_TIMEOUT = 120
    # The period for the publication of Bob's service descriptor (after the bootstrap). The Tor log at the
    # notice level contains no line about the loading of the descriptor (it is at the info level), therefore the sign is
    # the control port event HS_DESC UPLOADED. The typical time of publication of a v3 descriptor on
    # a fresh profile (the HSDir lookup, building the circuits, the upload) is tens of seconds, up to
    # 2–3 minutes with bridges; we take 150 s. It is not part of DELIVERY_WINDOW.
    PUBLISH_WINDOW = 150

    node = listener = client = None
    reply = None
    seen = []
    addr = None
    skip_reason = None
    fail_stage = "start"
    deliver_error = None
    hs_events = []
    client_hs_events = None

    @classmethod
    def setUpClass(cls):
        import tor_control
        cls.seen = []
        cls.hs_events = []
        cls.client_hs_events = None
        cls.deliver_error = None
        cls.skip_reason = None
        cls.fail_stage = "start"
        try:
            # a random onion key on each run: a repeated
            # publication of the same address by another Tor process breaks the client's connection
            cls.seed_b = os.urandom(32)
            cls.node = tor_control.TorNode(cls.seed_b, network=True)
            cls.node.start()
            cls.hs_events = cls._watch_hs_desc(cls.node)
            cls.listener = ot.OnionListener(lambda p: (cls.seen.append(p), RES)[1])
            cls.listener.start()
            cls.addr = cls.listener.publish(cls.node)
            cls.client = ot.SocksTor(network=True, control=True)  # test: the control port for HS_DESC
            cls.client.start()
            cls.client_hs_events = cls._watch_hs_desc(cls.client)
            cls.fail_stage = "client bootstrap"
            if not cls.client.wait_bootstrapped(cls.BOOT_TIMEOUT):
                cls.skip_reason = ("no access to the Tor network: client bootstrap not finished within %d s"
                                   % cls.BOOT_TIMEOUT)
            else:
                cls.fail_stage = "node bootstrap"
                cls._wait_node_boot()
        except Exception as e:  # noqa: BLE001
            # only the type name: the exception text may contain an address/bridge
            cls.skip_reason = "Tor did not start (%s)" % type(e).__name__
        if cls.skip_reason is None:
            cls._deliver()
        if cls.skip_reason is not None:
            logs = cls._logs_snapshot()
            if cls.fail_stage == "client bootstrap":
                who = "client (SocksTor)"
                stage_log = _scrubbed_client_log(cls.client)
                hs = "; client HS_DESC events: %s" % _hs_summary(cls.client_hs_events)
            else:
                who = "Bob's node"
                stage_log = _scrubbed_node_log(cls.node)
                hs = ""
            cls._cleanup()
            cls.log_snapshot = logs
            strict = bool(os.environ.get("MYRTANA_TOR_PATH", "").strip())
            if strict:
                # Tor is set explicitly (MYRTANA_TOR_PATH): a failure of the stage — a FAILURE, not a skip.
                raise AssertionError(
                    "Tor is set via MYRTANA_TOR_PATH, but stage «%s» failed: %s; "
                    "timeout: %d s%s; log %s (last %d lines):\n%s"
                    % (cls.fail_stage, cls.skip_reason, cls.BOOT_TIMEOUT, hs,
                       who, _LOG_TAIL_LINES, stage_log))
            raise unittest.SkipTest(
                "%s%s; log %s (last %d lines):\n%s"
                % (cls.skip_reason, hs, who, _LOG_TAIL_LINES, stage_log))
        if cls.reply is None:
            # the bootstrap passed, but REQ -> RES was not delivered: this is a FAILURE, not a skip.
            msg = ("Tor bootstrap passed, but the REQ_CONTACT -> RES_CONTACT delivery over onion did not "
                   "pass within %d s; last error: %s; HS_DESC events: %s; "
                   "frames accepted by the receiver: %s; frame_log (last %d):\n%s\n"
                   "client HS_DESC events: %s\n"
                   "client log (last %d lines):\n%s\n"
                   "Bob's node log (last %d lines):\n%s"
                   % (cls.DELIVERY_WINDOW, cls.deliver_error, _hs_summary(cls.hs_events),
                      cls.listener.stats.get("frames"), cls.DIAG_TAIL,
                      cls._frames_summary(cls.listener)[1],
                      _hs_summary(cls.client_hs_events),
                      _LOG_TAIL_LINES, _scrubbed_client_log(cls.client),
                      _LOG_TAIL_LINES, _scrubbed_node_log(cls.node)))
            cls._cleanup()
            raise AssertionError(msg)

    @classmethod
    def _wait_node_boot(cls):
        deadline = time.monotonic() + cls.BOOT_TIMEOUT
        while time.monotonic() < deadline:
            if "Bootstrapped 100%" in cls.node.log_text():
                return
            time.sleep(0.5)
        cls.skip_reason = ("no access to the Tor network: node bootstrap not finished within %d s"
                           % cls.BOOT_TIMEOUT)

    @classmethod
    def _deliver(cls):
        """Deliver REQ; on a failure cls.reply remains None, cls.deliver_error — the last error."""
        if cls.skip_reason is not None:
            return
        sender = cls.client.sender(timeout=60)
        deadline = time.monotonic() + cls.DELIVERY_WINDOW
        while time.monotonic() < deadline:
            try:
                cls.reply = sender.send(cls.addr, REQ)
                if cls.reply is not None:
                    return
                cls.deliver_error = "reply is empty (None)"
            except ot.TransportError as e:
                cls.deliver_error = _scrub_text("%s: %s" % (type(e).__name__, e))
            time.sleep(cls.RETRY_PAUSE)

    DIAG_TAIL = 20

    @classmethod
    def _frames_summary(cls, listener):
        """The last 20 records of frame_log: 'seq type action reason replied reply_len'.

        No per-message tag, no addresses/IKs/bridges.
"""
        try:
            rows = listener.frame_log()
        except Exception:  # noqa: BLE001
            return 0, "frame_log unavailable"
        lines = ["%s %s %s %s %s %s" % tuple(r[:6])
                 for r in rows[-cls.DIAG_TAIL:]]
        return len(rows), ("\n".join(lines) if lines else "empty")

    @classmethod
    def _delivery_diag(cls, ctx, attempts):
        """Diagnostics of the non-delivery of DATA_ENVELOPE: frames, the decisions of Bob, the number of attempts/frames."""
        n_frames, frames = cls._frames_summary(ctx.listener)
        decs = list(ctx.bob_decisions)
        dlines = ["%s %s %s %s" % (i + 1, a, r, "ack" if k else "no-ack")
                  for i, (a, r, k) in enumerate(decs)][-cls.DIAG_TAIL:]
        note = "" if n_frames == len(decs) else (
            " (WARNING: frame_log=%d, bob_decisions=%d - do not match)" % (n_frames, len(decs)))
        return ("send attempts: %d; frames that reached Bob (frame_log): %d; "
                "route calls: %d%s\n"
                "frame_log (last %d; seq type action reason replied reply_len):\n%s\n"
                "Bob's decisions (last %d; n action reason ack; "
                "for EXCEPTION reason = 'Type: cleaned text'):\n%s"
                % (attempts, n_frames, len(decs), note, cls.DIAG_TAIL, frames,
                   cls.DIAG_TAIL, "\n".join(dlines) if dlines else "empty"))

    @staticmethod
    def _watch_hs_desc(tor):
        """Subscribe to HS_DESC of the node; return the list of (action, reason) without addresses."""
        from stem.control import EventType
        ctl = getattr(tor, "_ctl", None)
        if ctl is None:
            return None  # SocksTor without control=True: ControlPort 0, there are no events
        events = []

        def on_event(ev):
            events.append((str(getattr(ev, "action", "")), str(getattr(ev, "reason", None) or "")))

        ctl.add_event_listener(on_event, EventType.HS_DESC)
        return events

    @staticmethod
    def _wait_published(events, timeout):
        """Wait for HS_DESC UPLOADED; return the number of successful uploads."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            n = sum(1 for a, _r in list(events) if a == "UPLOADED")
            if n:
                return n
            time.sleep(1)
        return 0

    @classmethod
    def _logs_snapshot(cls):
        out = []
        for o in (cls.node, cls.client):
            try:
                out.append(o.log_text() if o else "")
            except Exception:  # noqa: BLE001
                out.append("")
        return out

    @classmethod
    def _cleanup(cls):
        for stop in (cls.client, cls.listener, cls.node):
            try:
                if stop:
                    stop.stop()
            except Exception:  # noqa: BLE001
                pass

    @classmethod
    def tearDownClass(cls):
        cls._cleanup()

    def test_delivery_req_contact_res_contact(self):
        self.assertEqual(self.reply, RES)
        self.assertEqual(self.seen[0], REQ)
        self.assertGreaterEqual(self.listener.stats["replies"], 1)

    def test_delivery_data_envelope_ack(self):
        """DATA_ENVELOPE (the first with IS_EPOCH_INIT) over the onion to Bob, the ACK_BUNDLE as the reply frame.

        The contact (REQ_CONTACT / RES_CONTACT) is established by local calls of Link.route
        after the pattern of nettest_b2_pkgE_integration: there is no reply to these packets (13.2), and the listener
        waits for the next frame up to L_MAX when route returns None, therefore they do not go over the onion.
        Over the onion goes DATA_ENVELOPE; Alice (the SocksTor client of the class) sends it, Bob
        accepts it on his OnionListener under his own TorNode (a separate profile).
"""
        import shutil
        import tempfile
        import tor_control
        import protocol_a as pa
        from protocol_a import Action, Reason
        ctx = _Peer2Scenario()
        try:
            # The class runs only when MYRTANA_TOR_PATH is set: a failure of the stage —
            # a FAILURE, not a skip (as in setUpClass).
            try:
                ctx.setup(tor_control)
            except Exception as e:  # noqa: BLE001
                self.fail("Bob's Tor did not start (%s); MYRTANA_TOR_PATH is set" % type(e).__name__)
            hs_events = self._watch_hs_desc(ctx.tor)
            if not ctx.wait_boot(self.BOOT_TIMEOUT):
                self.fail("Bob's node bootstrap not finished within %d s; MYRTANA_TOR_PATH is set"
                          % self.BOOT_TIMEOUT)
            # The publication of Bob's descriptor: we wait for HS_DESC UPLOADED before the first sending.
            # (the listener is subscribed after the setup, before the bootstrap: the upload goes only after it.)
            published = self._wait_published(hs_events, self.PUBLISH_WINDOW)
            if not published:
                self.fail("Bob's descriptor not published within %d s (bootstrap passed); "
                          "HS_DESC events: %s; Bob's node log (last %d lines):\n%s"
                          % (self.PUBLISH_WINDOW, _hs_summary(hs_events), _LOG_TAIL_LINES,
                             _scrubbed_node_log(ctx.tor)))
            sender = self.client.sender(timeout=60)
            reply = None
            last_err = None
            attempts = 0
            deadline = time.monotonic() + self.DELIVERY_WINDOW
            while time.monotonic() < deadline:
                attempts += 1
                try:
                    reply = sender.send(ctx.addr, ctx.env)
                    if reply is not None:
                        break
                    last_err = "reply is empty (None)"
                except ot.TransportError as e:
                    last_err = _scrub_text("%s: %s" % (type(e).__name__, e))
                time.sleep(self.RETRY_PAUSE)
            if reply is None:
                self.fail("descriptor published (HS_DESC UPLOADED x%d), but DATA_ENVELOPE delivery "
                          "over onion did not pass within %d s, attempts %d; last error: %s; "
                          "HS_DESC events: %s; client HS_DESC events: %s;\n%s\n"
                          "client log (last %d lines):\n%s\n"
                          "Bob's node log (last %d lines):\n%s"
                          % (published, self.DELIVERY_WINDOW, attempts, last_err,
                             _hs_summary(hs_events), _hs_summary(self.client_hs_events),
                             self._delivery_diag(ctx, attempts),
                             _LOG_TAIL_LINES, _scrubbed_client_log(self.client),
                             _LOG_TAIL_LINES, _scrubbed_node_log(ctx.tor)))
            # The envelope was IS_EPOCH_INIT and decrypted at Bob's.
            self.assertTrue(wire.parse_envelope(ctx.env).flags & wire.FLAG_EPOCH_INIT)
            self.assertIn(ctx.text, [d.plaintext for d in ctx.decisions if d is not None])
            # The reply as a frame — ACK_BUNDLE.
            self.assertEqual(reply[1], wire.T_ACK_BUNDLE)
            self.assertEqual(len(reply), wire.ACK_LEN_NO_BLOCK)
            a = ctx.alice.link.route(reply, ctx.bob.clock + 1000)
            self.assertEqual((a.action, a.reason), (Action.ACCEPT, Reason.OK))
            self.assertEqual(ctx.alice.node.get_outbound(ctx.msg_id).status, pa.STATUS_CLOSED)
        finally:
            ctx.close()

    def test_tor_logs_have_no_onion_address(self):
        for name, obj in (("node", self.node), ("client", self.client)):
            text = obj.log_text()
            self.assertTrue(text, "tor log (%s) is empty" % name)
            self.assertNotIn(self.addr, text)
            self.assertIsNone(re.search(r"[a-z2-7]{56}\.onion", text, re.IGNORECASE), "full onion address in the log (%s)" % name)
            self.assertIsNone(_B32_56.search(text.lower()), "a 56-character base32 string in the log (%s)" % name)


if __name__ == "__main__":
    unittest.main()
