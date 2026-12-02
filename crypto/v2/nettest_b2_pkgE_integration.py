"""Packet E, items 2 and 3: the integration of two local Tor nodes and the check of the logs (1.12).

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest nettest_b2_pkgE_integration -v

What is done
------------
* Two isolated nodes: each has its own master seed (a test seed, not a project secret), its own
  tor process (tor_control.TorNode: a temporary DataDirectory, DisableNetwork 1) and its own
  KeyStore database in a temporary folder. Production databases are not used.
* The address of each node is created by ADD_ONION from the master seed and is checked against the address derived by
  derive.derive_from_master_seed. The addresses serve as the identifiers of the nodes on the "bus" OnionBus.
* The transport over onion is not connected in the project (link.py: "Sending replies to the network, Tor — not
  here"), and the nodes are started with DisableNetwork 1. Therefore the transfer of bytes between the nodes
  is simulated: OnionBus finds the node by the destination address and calls its Link.route(data,
  clock). The packets are real protocol bytes with real Ed25519 signatures.
  The step "delivery of bytes through SOCKS/hidden service" is marked skip (test_9_*), not invented.
* The scenario: REQ_CONTACT (Alice → Bob, buffer 13.2, no reply) → RES_CONTACT (Bob → Alice,
  100 X25519 pre-keys of Bob; Alice's pool) → DATA_ENVELOPE x2 (EpochSender, IS_EPOCH_INIT and
  the next index) → ACK_BUNDLE (Bob → Alice, outbound_pending is closed) → a repeat of the envelope
  (ACK DUPLICATE) → ERR_STALE_REQUEST 0x11 (REQ_BUNDLE with created_at outside the window W).
* The time — only by parameters (the clock of each node — the clock field, ms). There is no sleep in the test
  (the wait for the control port — inside tor_control.TorNode.start, existing code).
* LogCheckTests (rule 1.12): the log myrtana.* (capture by a handler on the logger
  "myrtana", one process — shared by both nodes) and the tor.log of each node (read before the
  node is stopped, while the folder exists) are checked by regular expressions. Only the number of matches
  for each pattern goes into the output; the matches themselves are not printed.

Without tor (no MYRTANA_TOR_PATH and no tor in PATH) the classes are skipped (skip), not failed.
The addresses, IKs and keys are not printed in the test output or in the error texts.

the non-Tor class FreshSeedsTests was moved to test_b2_pkgE_local.py
(the full suite).
"""

import base64
import hashlib
import logging
import os
import re
import shutil
import sys
import tempfile
import time
import unittest

import derive
import ed25519_lib
import epoch_send
import link
import protocol_a as pa
import protocol_b1b as pb
import storage
import tor_control as tc
import wire
from protocol_a import Action, Reason

TOR_SKIP_REASON = "tor not found: set MYRTANA_TOR_PATH or add tor to PATH"

def fresh_master_seeds():
    """A pair of fresh master seeds (64 bytes) for one run.

    A random onion key on each run: a repeated
    publication of the same address by another Tor process breaks the client's connection.
"""
    return os.urandom(64), os.urandom(64)

T0 = 1_794_700_000_000          # the initial time of the scenario, ms
MIN = 60_000
MARKER = "MYRTANA-PKGE-PLAINTEXT-MARKER-open-text-7c1f"   # the marker of the plaintext


def _tor_available():
    try:
        tc.tor_path()
        return True
    except tc.TorError:
        return False


TOR_OK = _tor_available()


def _h(tag, n=32):
    return hashlib.sha256(b"pkgE-" + tag).digest()[:n]


# ---------------------------------------------------------------- capture of the log myrtana.*

class _Capture(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.setFormatter(logging.Formatter("%(name)s %(levelname)s %(message)s"))
        self.lines = []

    def emit(self, record):
        self.lines.append(self.format(record))   # with the text of the exception, if there is one


# ---------------------------------------------------------------- the node and the "bus" by onion address

class Peer:
    """One profile: the master seed → IK and the onion address; its own tor and its own database."""

    def __init__(self, name, master_seed, workdir, clock):
        self.name = name
        keys = derive.derive_from_master_seed(master_seed)
        self._ik_seed = keys.ik_seed
        self.ik = keys.ik_public
        self.expected_onion = keys.onion_address
        self.clock = clock
        self.tor = tc.TorNode(master_seed)
        self.tor_dir = None
        self.tor_proc = None
        self.onion = None
        self.store = storage.KeyStore.create(
            os.path.join(workdir, f"{name}.sqlite"), os.urandom(24).hex())
        self.node = pa.ProtocolA(self.store, self.ik, ack_signer=self.sign)
        self.bob = pb.BobIssuer(self.node, self.store, self._ik_seed)
        self.link = link.Link(node=self.node, store=self.store, bob=self.bob,
                              confirm_tofu=lambda ik, sn: True)  # a simulated confirmation by the user (17.5)
        self.sender = epoch_send.EpochSender(self.store, self.ik, self.sign)

    def sign(self, message):
        return ed25519_lib.sign(self._ik_seed, message)

    def start_tor(self):
        self.tor.start()
        self.tor_dir = self.tor._dir
        self.tor_proc = self.tor._proc
        self.onion = self.tor.publish() + ".onion"

    def receive(self, data):
        """The function of the node: the incoming bytes → Link.route by the clock of the node."""
        return self.link.route(data, self.clock)

    def close(self):
        try:
            self.store.close()
        finally:
            self.tor.stop()


class OnionBus:
    """A simulated delivery: the destination address → the receive function of the node. There is no network."""

    def __init__(self):
        self._peers = {}
        self.delivered = 0

    def register(self, peer):
        self._peers[peer.onion] = peer

    def send(self, dst_onion, data):
        peer = self._peers.get(dst_onion)
        if peer is None:
            raise LookupError("destination node is not registered")
        self.delivered += 1
        return peer.receive(bytes(data))


# ---------------------------------------------------------------- assembly of packets

def build_req_contact(peer, created_at, nonce):
    sig = peer.sign(wire.signed_req_contact(peer.ik, created_at, nonce))
    data = (bytes([wire.VER, wire.T_REQ_CONTACT]) + peer.ik
            + created_at.to_bytes(8, "big") + nonce + sig)
    assert len(data) == wire.REQ_CONTACT_LEN
    return data


def issue_res_contact(bob, ik_a, nonce_a):
    """Bob accepts the request: 100 X25519 pre-keys (ACTIVE) for IK_A in his database in one
    transaction, and the signed RES_CONTACT. There is no RES_CONTACT assembler in the project — following the pattern of
    test_b2_114 and protocol_b1b._issue_tx."""
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    entries = []
    taken = set()
    while len(entries) < wire.KEY_COUNT:
        key_id = os.urandom(4)
        if key_id in taken:
            continue
        taken.add(key_id)
        priv = X25519PrivateKey.generate()
        entries.append((key_id, priv.private_bytes_raw(), priv.public_key().public_bytes_raw()))
    keys = b"".join(k + pub for k, _raw, pub in entries)
    sig = bob.sign(wire.signed_res_contact(ik_a, bob.ik, nonce_a, keys))
    with bob.store.transaction():
        for key_id, raw, _pub in entries:
            bob.store.put_prekey(ik_a, key_id, raw, storage.STATUS_ACTIVE)
    data = (bytes([wire.VER, wire.T_RES_CONTACT]) + bob.ik + nonce_a
            + bytes([wire.KEY_COUNT]) + keys + sig)
    assert len(data) == wire.RES_CONTACT_LEN
    return data


def alice_store_pool(alice, res, system_time):
    """The caller after ACCEPT of RES_CONTACT: the pool of 100 keys of Alice (12.2) in one transaction."""
    entries = [(res.keys[i:i + 4], res.keys[i + 4:i + 36]) for i in range(0, wire.KEYS_LEN, 36)]
    with alice.store.transaction():
        alice.store.alice_store_pool(res.ik_b, res.nonce_a, entries, system_time)


def build_req_bundle(peer, recipient_ik, created_at, nonce, flags=0):
    """REQ_BUNDLE from peer to recipient_ik (the recipient IK_B is signed, M1)."""
    sig = peer.sign(wire.signed_req_bundle(peer.ik, recipient_ik, created_at, nonce, flags))
    return wire.build_req_bundle(peer.ik, recipient_ik, created_at, nonce, flags, sig)


def build_err_stale(bob, ik_a, nonce_a):
    """ERR_STALE_REQUEST (0x11, section 9): VER || 0x11 || IK_B || nonce_A || sig — 130 bytes."""
    signed = wire.signed_error(wire.T_ERR_STALE_REQUEST, ik_a=ik_a, ik_b=bob.ik,
                               ik_s=b"", ik_r=b"", ref={"nonce_a": nonce_a})
    return bytes([wire.VER, wire.T_ERR_STALE_REQUEST]) + bob.ik + nonce_a + bob.sign(signed)


# ---------------------------------------------------------------- the scenario (one run per module)

class Run:
    """The results of the steps. Only decisions and signs; there are no addresses and keys in the fields for output."""


_RUN = None


def run_scenario(t0=T0):
    """One run per process: both test classes read its results."""
    global _RUN
    if _RUN is not None:
        if isinstance(_RUN, BaseException):
            raise _RUN
        return _RUN
    try:
        _RUN = _run(t0)
    except BaseException as e:   # a repeated call does not restart tor
        _RUN = e
        raise
    return _RUN


def _run(t0):
    r = Run()
    cap = _Capture()
    root = logging.getLogger("myrtana")
    old_level = root.level
    root.setLevel(logging.DEBUG)
    root.addHandler(cap)
    workdir = tempfile.mkdtemp(prefix="myrt_pkgE_")
    peers = []
    try:
        master_a, master_b = fresh_master_seeds()  # fresh for each run (not at import)
        alice = Peer("alice", master_a, workdir, t0)
        peers.append(alice)
        bob = Peer("bob", master_b, workdir, t0)
        peers.append(bob)
        for p in peers:
            p.start_tor()
        r.onion_match = [p.onion == p.expected_onion for p in peers]
        r.onion_distinct = alice.onion != bob.onion
        r.onion_format = [bool(re.fullmatch(r"[a-z2-7]{56}\.onion", p.onion)) for p in peers]
        r.ik_distinct = alice.ik != bob.ik
        bus = OnionBus()
        for p in peers:
            bus.register(p)

        # 1. REQ_CONTACT: Alice knows only Bob's address (peer_ik = None).
        nonce_c = _h(b"req-contact")
        alice.node.open_request(pa.KIND_REQ_CONTACT, nonce_c, None, alice.clock)
        req = build_req_contact(alice, alice.clock, nonce_c)
        bob.clock = t0 + MIN
        r.req_contact_reply = bus.send(bob.onion, req)
        r.pending_after_req = len(bob.link.pending)
        # "Accept" by Bob: the request from the buffer, IK_A — from the checked packet.
        parsed = wire.parse_req_contact(req)
        r.pending_removed = bob.link.pending.remove(parsed.nonce_a)
        res_bytes = issue_res_contact(bob, parsed.ik_a, parsed.nonce_a)
        r.bob_knows_alice = bob.store.has_contact(alice.ik)

        # 2. RES_CONTACT → Alice.
        alice.clock = t0 + 2 * MIN
        d = bus.send(alice.onion, res_bytes)
        r.res_contact = (d.action, d.reason)
        r.res_contact_signer_ok = d.packet is not None and d.packet.ik_b == bob.ik
        r.res_contact_request_closed = alice.node.get_request(nonce_c) is None
        alice_store_pool(alice, d.packet, alice.clock)
        r.pool_available = alice.store.alice_count(bob.ik, "AVAILABLE")

        # 3. DATA_ENVELOPE x2 → Bob; ACK_BUNDLE → Alice.
        r.envelopes = []
        r.acks = []
        r.outbound_status = []
        envs = []
        for i in (1, 2):
            alice.clock = t0 + (2 + i) * MIN
            msg_id = _h(b"msg-%d" % i, 16)
            text = f"{MARKER}-{i}".encode("utf-8")
            alice.node.add_outbound(msg_id, bob.ik, alice.clock)
            env = alice.sender.send(bob.ik, msg_id, alice.clock, text)
            envs.append(env)
            bob.clock = alice.clock + 1000
            d = bus.send(bob.onion, env)
            flags = wire.parse_envelope(env).flags
            r.envelopes.append((d.action, d.reason, d.plaintext == text,
                                bool(flags & wire.FLAG_EPOCH_INIT), d.ack is not None))
            alice.clock = bob.clock + 1000
            a = bus.send(alice.onion, d.ack)
            r.acks.append((a.action, a.reason, len(d.ack), d.ack[1]))
            r.outbound_status.append(alice.node.get_outbound(msg_id).status)
        r.pool_available_after = alice.store.alice_count(bob.ik, "AVAILABLE")

        # 4. A repeat of the first envelope: ACK DUPLICATE; Alice's record is already closed.
        bob.clock = alice.clock + 1000
        d = bus.send(bob.onion, envs[0])
        r.dup = (d.action, d.reason, d.plaintext is None,
                 d.ack is not None and wire.parse_ack_bundle(d.ack).ack_kind)
        alice.clock = bob.clock + 1000
        a = bus.send(alice.onion, d.ack)
        r.dup_ack_at_alice = (a.action, a.reason)

        # 5. ERR_STALE_REQUEST 0x11. Bob's clock is ahead of Alice's clock by W + 1 min: REQ_BUNDLE with
        #    created_at by Alice's clock for Bob is older than the window (11.1). Alice's request (TTL Q) by her
        #    clock is still open, therefore the error is accepted and the request is cancelled (rule 6).
        alice.clock += MIN
        nonce_b = _h(b"req-bundle-stale")
        alice.node.open_request(pa.KIND_REQ_BUNDLE, nonce_b, bob.ik, alice.clock)
        rb = build_req_bundle(alice, bob.ik, alice.clock, nonce_b)
        bob.clock = alice.clock + pa.W_MS + MIN
        d = bus.send(bob.onion, rb)
        r.stale_at_bob = (d.action, d.reason)
        err = build_err_stale(bob, d.packet.ik_a, d.packet.nonce_a)
        r.err_len = len(err)
        r.err_type = err[1]
        alice.clock += 1000
        e = bus.send(alice.onion, err)
        r.err_at_alice = (e.action, e.reason)
        r.err_ptype = e.packet.ptype if e.packet is not None else None
        r.stale_request_cancelled = alice.node.get_request(nonce_b) is None
        # A repeat of the same error: the request is already gone — silently.
        e2 = bus.send(alice.onion, err)
        r.err_repeat = (e2.action, e2.reason)
        r.delivered = bus.delivered

        # The logs of tor — while the folders exist.
        r.tor_logs = {p.name: p.tor.log_text() for p in peers}
        r.tor_dirs = [p.tor_dir for p in peers]
        r.tor_procs = [p.tor_proc for p in peers]
        r.ik_list = [p.ik for p in peers]
        r.onion_list = [p.onion for p in peers]
    finally:
        try:
            for p in peers:
                p.close()
        finally:
            shutil.rmtree(workdir, ignore_errors=True)
            root.removeHandler(cap)
            root.setLevel(old_level)
    r.tor_dirs_removed = [d is not None and not os.path.exists(d) for d in r.tor_dirs]
    r.tor_procs_exited = [p is not None and p.poll() is not None for p in r.tor_procs]
    r.workdir_removed = not os.path.exists(workdir)
    r.myrtana_log = "\n".join(cap.lines)
    r.myrtana_records = len(cap.lines)
    return r


# ---------------------------------------------------------------- tests


@unittest.skipUnless(TOR_OK, TOR_SKIP_REASON)
class TwoTorIntegrationTests(unittest.TestCase):
    """Two local tor processes (DisableNetwork 1), the exchange through the simulated delivery to the onion address."""

    @classmethod
    def setUpClass(cls):
        cls.r = run_scenario()

    def test_1_onion_addresses_match_derive(self):
        r = self.r
        self.assertTrue(all(r.onion_match), "ADD_ONION address does not match derive")
        self.assertTrue(all(r.onion_format), "address is not v3")
        self.assertTrue(r.onion_distinct, "node addresses match")
        self.assertTrue(r.ik_distinct, "node IKs match")

    def test_2_req_contact_buffered_without_reply(self):
        r = self.r
        self.assertIsNone(r.req_contact_reply)          # there is no reply to REQ_CONTACT (13.2)
        self.assertEqual(r.pending_after_req, 1)
        self.assertTrue(r.pending_removed)
        self.assertTrue(r.bob_knows_alice)

    def test_3_res_contact_accepted_pool_stored(self):
        r = self.r
        self.assertEqual(r.res_contact, (Action.ACCEPT, Reason.OK))
        self.assertTrue(r.res_contact_signer_ok, "RES_CONTACT signer is not Bob")
        self.assertTrue(r.res_contact_request_closed)
        self.assertEqual(r.pool_available, wire.KEY_COUNT)

    def test_4_data_envelopes_decrypted(self):
        r = self.r
        self.assertEqual(len(r.envelopes), 2)
        for i, (action, reason, text_ok, init, has_ack) in enumerate(r.envelopes):
            self.assertEqual((action, reason), (Action.ACCEPT, Reason.OK))
            self.assertTrue(text_ok, "plaintext does not match")
            self.assertEqual(init, i == 0)              # the first — IS_EPOCH_INIT, the second — not
            self.assertTrue(has_ack)
        self.assertEqual(r.pool_available_after, wire.KEY_COUNT - 1)   # one key per epoch

    def test_5_ack_bundle_closes_outbound(self):
        r = self.r
        for action, reason, length, ptype in r.acks:
            self.assertEqual((action, reason), (Action.ACCEPT, Reason.OK))
            self.assertEqual(length, wire.ACK_LEN_NO_BLOCK)
            self.assertEqual(ptype, wire.T_ACK_BUNDLE)
        self.assertEqual(r.outbound_status, [pa.STATUS_CLOSED, pa.STATUS_CLOSED])

    def test_6_duplicate_envelope_gets_ack_duplicate(self):
        r = self.r
        self.assertEqual(r.dup, (Action.REPLY_ACK, Reason.DUPLICATE_MSG_ID, True, 0x01))
        self.assertEqual(r.dup_ack_at_alice, (Action.DROP, Reason.OUTBOUND_CLOSED))

    def test_7_err_stale_request_0x11(self):
        r = self.r
        self.assertEqual(r.stale_at_bob, (Action.REPLY_STALE, Reason.EXPIRED))
        self.assertEqual((r.err_len, r.err_type), (130, wire.T_ERR_STALE_REQUEST))
        self.assertEqual(r.err_at_alice, (Action.ACCEPT, Reason.OK))
        self.assertEqual(r.err_ptype, wire.T_ERR_STALE_REQUEST)
        self.assertTrue(r.stale_request_cancelled)
        self.assertEqual(r.err_repeat, (Action.DROP, Reason.NO_PENDING))

    def test_8_tor_profiles_removed_processes_stopped(self):
        r = self.r
        self.assertTrue(all(r.tor_dirs_removed))
        self.assertTrue(all(r.tor_procs_exited))
        self.assertTrue(r.workdir_removed)
        self.assertEqual(r.delivered, 11)



@unittest.skipUnless(TOR_OK, TOR_SKIP_REASON)
class OnionDeliveryTests(unittest.TestCase):
    """test_9: the delivery of bytes through SOCKS/hidden service (packet E, step 1 of the statement).

    Real network: the client SocksTor, Bob's listener — an OnionListener on a TorNode with the publication.
    The scenario and the collection of diagnostics — as in nettest_b2_onion (_Peer2Scenario, B_TorIntegration).
    With MYRTANA_TOR_PATH set, any failure of the stage is a fail with the stage and the log; without the variable —
    a skip with the reason. The delivery logic was not changed.
"""

    BOOT_TIMEOUT = 120
    PUBLISH_WINDOW = 150
    DELIVERY_WINDOW = 180
    RETRY_PAUSE = 15

    def _stage_fail(self, stage, reason, ctx=None, client=None):
        """The stage is not passed: with MYRTANA_TOR_PATH — a fail with the log, otherwise — a skip with the reason."""
        import nettest_b2_onion as tb
        msg = "stage «%s»: %s" % (stage, reason)
        if os.environ.get(tc.ENV_TOR_PATH, "").strip():
            logs = ""
            if client is not None:
                logs += "client log:\n%s\n" % tb._scrubbed_client_log(client)
            if ctx is not None and ctx.tor is not None:
                logs += "Bob's node log:\n%s" % tb._scrubbed_node_log(ctx.tor)
            self.fail(msg + "; MYRTANA_TOR_PATH is set\n" + logs)
        self.skipTest(msg + " (MYRTANA_TOR_PATH is not set)")

    def test_9_onion_transport_delivery(self):
        import nettest_b2_onion as tb
        import onion_transport as ot
        import protocol_a as pa
        from protocol_a import Action, Reason as R
        stage = "start Bob's Tor"
        ctx = tb._Peer2Scenario()
        client = None
        try:
            try:
                ctx.setup(tc)
            except Exception as e:  # noqa: BLE001
                self._stage_fail(stage, "Bob's Tor did not start (%s)" % type(e).__name__, ctx)
            hs_events = tb.B_TorIntegration._watch_hs_desc(ctx.tor)
            stage = "start client"
            try:
                client = ot.SocksTor(network=True, control=True)
                client.start()
            except Exception as e:  # noqa: BLE001
                self._stage_fail(stage, "client tor did not start (%s)" % type(e).__name__,
                                 ctx, client)
            client_events = tb.B_TorIntegration._watch_hs_desc(client)
            stage = "client bootstrap"
            if not client.wait_bootstrapped(self.BOOT_TIMEOUT):
                self._stage_fail(stage, "not finished within %d s" % self.BOOT_TIMEOUT, ctx, client)
            stage = "Bob's node bootstrap"
            if not ctx.wait_boot(self.BOOT_TIMEOUT):
                self._stage_fail(stage, "not finished within %d s" % self.BOOT_TIMEOUT, ctx, client)
            stage = "Bob's descriptor publication"
            if not tb.B_TorIntegration._wait_published(hs_events, self.PUBLISH_WINDOW):
                self._stage_fail(stage, "HS_DESC UPLOADED not received within %d s; events: %s"
                                 % (self.PUBLISH_WINDOW, tb._hs_summary(hs_events)), ctx, client)
            stage = "delivery over onion"
            sender = client.sender(timeout=60)
            reply, last_err = None, None
            deadline = time.monotonic() + self.DELIVERY_WINDOW
            while time.monotonic() < deadline:
                try:
                    reply = sender.send(ctx.addr, ctx.env)
                    if reply is not None:
                        break
                    last_err = "reply is empty (None)"
                except ot.TransportError as e:
                    last_err = tb._scrub_text("%s: %s" % (type(e).__name__, e))
                time.sleep(self.RETRY_PAUSE)
            if reply is None:
                self._stage_fail(stage, "did not pass within %d s; last error: %s; HS_DESC events "
                                 "of the client: %s" % (self.DELIVERY_WINDOW, last_err,
                                                  tb._hs_summary(client_events)), ctx, client)
            self.assertEqual(reply[1], wire.T_ACK_BUNDLE)
            self.assertEqual(len(reply), wire.ACK_LEN_NO_BLOCK)
            a = ctx.alice.link.route(reply, ctx.bob.clock + 1000)
            self.assertEqual((a.action, a.reason), (Action.ACCEPT, R.OK))
            self.assertEqual(ctx.alice.node.get_outbound(ctx.msg_id).status, pa.STATUS_CLOSED)
        finally:
            if client is not None:
                try:
                    client.stop()
                except Exception:  # noqa: BLE001
                    pass
            ctx.close()


# Patterns of rule 1.12. The common regular expressions and the exact values of this run.
GENERIC = {
    "onion_address": re.compile(r"[a-z2-7]{56}\.onion", re.IGNORECASE),
    "ik_hex64": re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])"),
    "ik_base32": re.compile(r"(?<![A-Za-z2-7])[A-Za-z2-7]{52}(?:====)?(?![A-Za-z2-7])"),
}


def exact_patterns(r):
    """The exact values: the addresses (with the suffix and without), Contact_ID = IK in hex, base32, base64,
    the raw bytes; the marker of the plaintext."""
    # (the value, case-insensitive)
    sids = [(o[: -len(".onion")], True) for o in r.onion_list]
    contact = []
    for ik in r.ik_list:
        contact += [(ik.hex(), True),
                    (base64.b32encode(ik).decode("ascii").rstrip("="), True),
                    (base64.b64encode(ik).decode("ascii"), False),
                    (ik.decode("latin-1"), False)]
    return {
        "onion_exact": sids,
        "contact_id": contact,
        "plaintext_marker": [(MARKER, False), (MARKER.encode("utf-8").hex(), True)],
    }


def count_matches(r):
    """{source: {pattern: count}}. The sources: myrtana.* (the common log of the process), tor.log of A and B."""
    sources = {"myrtana": r.myrtana_log,
               "tor_alice": r.tor_logs["alice"],
               "tor_bob": r.tor_logs["bob"]}
    exact = exact_patterns(r)
    out = {}
    for name, text in sources.items():
        counts = {k: len(rx.findall(text)) for k, rx in GENERIC.items()}
        low = text.lower()
        for k, values in exact.items():
            counts[k] = sum(low.count(v.lower()) if ci else text.count(v) for v, ci in values)
        out[name] = counts
    return out


@unittest.skipUnless(TOR_OK, TOR_SKIP_REASON)
class LogCheckTests(unittest.TestCase):
    """Rule 1.12: there are no onion addresses, IK/Contact_ID and plaintext in the logs."""

    @classmethod
    def setUpClass(cls):
        cls.r = run_scenario()
        cls.counts = count_matches(cls.r)

    def test_logs_present(self):
        self.assertGreater(self.r.myrtana_records, 0)       # the check is not on an empty log
        self.assertTrue(self.r.tor_logs["alice"])
        self.assertTrue(self.r.tor_logs["bob"])

    def test_patterns_detect_injected_values(self):
        """A control of the patterns: on an artificial text with the needed values the count is not zero."""
        r = self.r
        fake = type("R", (), {})()
        fake.onion_list, fake.ik_list = r.onion_list, r.ik_list
        ik = r.ik_list[0]
        fake.myrtana_log = " ".join([r.onion_list[0], ik.hex(),
                                     base64.b32encode(ik).decode("ascii"), MARKER])
        fake.tor_logs = {"alice": "", "bob": ""}
        c = count_matches(fake)["myrtana"]
        for k in ("onion_address", "ik_hex64", "ik_base32", "onion_exact", "contact_id",
                  "plaintext_marker"):
            self.assertGreater(c[k], 0, f"template {k} did not match")

    def test_zero_matches(self):
        for src, counts in self.counts.items():
            sys.stderr.write("LOGCHECK " + src + ": "
                             + ", ".join(f"{k}={v}" for k, v in counts.items()) + "\n")
        for src, counts in self.counts.items():
            for k, v in counts.items():
                self.assertEqual(v, 0, f"{src}: template {k}")


if __name__ == "__main__":
    unittest.main()
