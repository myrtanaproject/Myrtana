"""Task 231 (step 5.8): the Python side of the loopback run (format 2 only).

The transport (two FIFO queues of frames in memory, the same order and labels as the Rust
`myrtana_proto::loopback::Loopback`) and the driver of the common specification `frames_231.json`
/ `frames_231.md` over Python nodes. The nodes are the real modules of `myrtana_pub\\crypto\\v2`
(`protocol_a`, `link`, `protocol_bob_contact`, `epoch_send`, `outbox`, `storage`, `core_entry`),
nothing of them is changed. Only the random draws are replaced (the spec, section 2): the node
takes bytes from its DRBG stream. Synthetic data only.

Modes (run with `python -B -I`, PYTHONDONTWRITEBYTECODE=1):

  py_loop_231.py run   <out.jsonl>            all scenarios of the spec, Python <-> Python;
                                              the journal (one JSON line per step) is written
                                              to <out.jsonl>; the differences from the `expect`
                                              of the spec go to stderr (exit code 3).
  py_loop_231.py serve <A|B> <workdir>        one Python node over stdin/stdout for the mixed
                                              run (the Rust driver proxies its steps here).

Environment: MYRTANA_V2 - the folder with crypto\\v2 (default: the sibling `myrtana_pub` of the
Rust workspace); MYRTANA_SPEC - frames_231.json (default: next to this file).

The line protocol of `serve` (tab separated, strings and bytes as lowercase hex of UTF-8, "-"
for none), one answer line per request line:
  APPLY op t nonce msg_id text accept incoming  ->  OK res ev out state   |   ERR message
  (ev: event codes joined by ","; out: frames joined by ","; state: the state JSON, hex)
  STATE                                         ->  OK state
"""

import collections
import hashlib
import json
import logging
import os
import re
import secrets
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
V2 = os.environ.get("MYRTANA_V2") or os.path.normpath(
    os.path.join(HERE, "..", "..", "..", "..", "..", "..", "myrtana_pub", "crypto", "v2"))
SPEC_PATH = os.environ.get("MYRTANA_SPEC") or os.path.join(HERE, "frames_231.json")
sys.path.insert(0, V2)

import core_entry  # noqa: E402
import ed25519_lib  # noqa: E402
import epoch_send  # noqa: E402
import card  # noqa: E402
import link as link_mod  # noqa: E402
import protocol_a as pa  # noqa: E402
import protocol_bob_contact as pbc  # noqa: E402
import storage  # noqa: E402
import wire  # noqa: E402
import test_fastsync  # noqa: E402,F401  PRAGMA synchronous = OFF only (no change of the data)

DRBG_DOMAIN = b"myrtana-231-drbg"
PASSWORD = "myrtana-231-synthetic-password"
STATUS_CLOSED = pa.STATUS_CLOSED
STATUS_OPEN = pa.STATUS_OPEN

# ------------------------------------------------------------------------------ DRBG


class Drbg:
    """block_i = SHA3-256(DRBG_DOMAIN || name || BE64(i)); the blocks concatenated; a draw of n
    bytes takes the next n bytes (frames_231.md, section 2)."""

    def __init__(self, name):
        self._name = name.encode("ascii")
        self._i = 0
        self._buf = b""

    def read(self, n):
        while len(self._buf) < n:
            self._buf += hashlib.sha3_256(
                DRBG_DOMAIN + self._name + self._i.to_bytes(8, "big")).digest()
            self._i += 1
        out, self._buf = self._buf[:n], self._buf[n:]
        return out


_CURRENT = [None]       # the DRBG of the node that executes the step


def _draw(n):
    return _CURRENT[0].read(n)


class _OsShim:
    @staticmethod
    def urandom(n):
        return _draw(n)


class _SecretsShim:
    @staticmethod
    def token_bytes(n=32):
        return _draw(n)

    @staticmethod
    def token_hex(n=32):
        return _draw(n).hex()

    compare_digest = staticmethod(secrets.compare_digest)


class _X25519Shim:
    """X25519PrivateKey.generate() of protocol_bob_contact: the 32 raw bytes from the DRBG, the
    public key is X25519(raw) with the standard clamping."""

    def __init__(self, raw):
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        self._raw = raw
        self._pub = X25519PrivateKey.from_private_bytes(raw).public_key().public_bytes_raw()

    @classmethod
    def generate(cls):
        return cls(_draw(32))

    def private_bytes_raw(self):
        return self._raw

    def public_key(self):
        return self

    def public_bytes_raw(self):
        return self._pub


def _install_draws():
    epoch_send.os = _OsShim                 # epoch_id (16), HPKE ephemeral private (32)
    pbc.secrets = _SecretsShim              # Key_ID (4)
    pbc._x25519 = lambda: _X25519Shim       # X25519 private key (32, raw)
    core_entry.secrets = _SecretsShim       # TofuQueue request id (token_hex(16))


# ------------------------------------------------------------------------------ journal helpers

FRAME_TYPES = {
    wire.T_DATA_ENVELOPE: "DATA_ENVELOPE", wire.T_REQ_BUNDLE: "REQ_BUNDLE",
    wire.T_RES_BUNDLE: "RES_BUNDLE", wire.T_ACK_BUNDLE: "ACK_BUNDLE",
    wire.T_REQ_CONTACT: "REQ_CONTACT", wire.T_RES_CONTACT: "RES_CONTACT",
    wire.T_ERR_RATE_LIMITED: "ERR_RATE_LIMITED", wire.T_ERR_STALE_REQUEST: "ERR_STALE_REQUEST",
    wire.T_ERR_EPOCH_EXCEEDED: "ERR_EPOCH_EXCEEDED", wire.T_ERR_KEY_LOST: "ERR_KEY_LOST",
    wire.T_ERR_EXPIRED: "ERR_EXPIRED",
}


def frame_type_name(data):
    if len(data) < 2:
        return "SHORT"
    return FRAME_TYPES.get(data[1], "0x%02x" % data[1])


def frame_hash(data):
    return hashlib.sha3_256(data).hexdigest()


def dumps(obj):
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=True)


# ------------------------------------------------------------------------------ the loopback


class Frame:
    def __init__(self, label, src, dst, data):
        self.label, self.src, self.dst, self.data = label, src, dst, data

    def journal(self):
        return {"f": self.label, "type": frame_type_name(self.data), "from": self.src,
                "to": self.dst, "len": len(self.data), "h": frame_hash(self.data)}


class Loopback:
    """Two FIFO queues, one per addressee; nothing moves by itself."""

    def __init__(self):
        self.queues = {"A": collections.deque(), "B": collections.deque()}
        self.emitted = 0

    def send(self, src, dst, data):
        self.emitted += 1
        f = Frame("F%d" % self.emitted, src, dst, bytes(data))
        self.queues[dst].append(f)
        return f

    def take(self, to):
        q = self.queues[to]
        return q.popleft() if q else None

    def duplicate_head(self, to):
        q = self.queues[to]
        if not q:
            return None
        self.emitted += 1
        head = q[0]
        copy = Frame("F%d" % self.emitted, head.src, head.dst, head.data)
        q.insert(1, copy)
        return copy

    def waiting(self, to):
        return len(self.queues[to])


# ------------------------------------------------------------------------------ the spec


def other(side):
    return "B" if side == "A" else "A"


class Spec:
    def __init__(self, path):
        with open(path, "r", encoding="utf-8") as fh:
            self.doc = json.load(fh)
        d = self.doc
        self.t0 = d["t0_ms"]
        self.salt = bytes.fromhex(d["store"]["salt"])
        self.nodes = {k: {"name": v["name"], "ik_seed": bytes.fromhex(v["ik_seed"]),
                          "onion_seed": bytes.fromhex(v["onion_seed"])}
                      for k, v in d["nodes"].items()}
        for k, n in self.nodes.items():
            n["ik"] = ed25519_lib.public_from_seed(n["ik_seed"])
            n["onion"] = card.onion_address_from_pubkey(
                ed25519_lib.public_from_seed(n["onion_seed"]))
        self.nonces = [(label, v["owner"], bytes.fromhex(v["hex"]))
                       for label, v in d["nonces"].items()]
        self.msgs = [(label, bytes.fromhex(v["id"]), v["text"]) for label, v in d["msgs"].items()]
        self.scenarios = {s["id"]: s for s in d["scenarios"]}
        self.order = [s["id"] for s in d["scenarios"]]

    def nonce(self, label):
        return next(n for (l, _o, n) in self.nonces if l == label)

    def msg(self, label):
        return next((i, t) for (l, i, t) in self.msgs if l == label)

    def steps_of(self, sid):
        chain = []
        cur = sid
        while cur is not None:
            if len(chain) > len(self.scenarios):
                raise ValueError("spec: a prelude cycle")
            sc = self.scenarios[cur]
            chain.append(sc)
            cur = sc.get("prelude")
        return [s for sc in reversed(chain) for s in sc["steps"]]


# ------------------------------------------------------------------------------ the node


class _EventLog(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.items = []         # (logger name, code)

    def emit(self, record):
        msg = record.getMessage()
        if record.name == "myrtana.link":
            msg = msg[len("link: "):] if msg.startswith("link: ") else msg
        if re.fullmatch(r"[A-Z][A-Z_0-9]*", msg):
            self.items.append((record.name, msg))

    def take(self):
        items, self.items = self.items, []
        return items


_LINK_RES = frozenset({"DROP_TYPE", "DROP_UNKNOWN_IK", "DROP_CONTACT_REJECTED",
                       "DROP_KNOWN_CONTACT", "DROP_RATE_LIMIT", "DROP_NODE_QUOTA",
                       "PENDING_ADMIT"})
_LINK_EV = frozenset({"TOFU_PENDING", "TOFU_QUEUE_REFUSED"})


def _install_log():
    h = _EventLog()
    for name in ("myrtana.protocol", "myrtana.link"):
        lg = logging.getLogger(name)
        lg.setLevel(logging.DEBUG)
        lg.addHandler(h)
        lg.propagate = False
    return h


class PyNode:
    """One Python node: a KeyStore in a folder of the caller, Link, Outgoing, TofuQueue."""

    def __init__(self, side, spec, workdir, log):
        self.side = side
        self.peer = other(side)
        self.spec = spec
        self.me = spec.nodes[side]
        self.pe = spec.nodes[self.peer]
        self.drbg = Drbg(side)              # survives restart (the "OS random")
        self.log = log
        self.now = 0
        folder = os.path.join(workdir, "node_" + side)
        os.mkdir(folder)
        self.path = os.path.join(folder, "keys.sqlite")
        self.store = storage.KeyStore.create(
            self.path, PASSWORD, salt=spec.salt,
            node_seeds=(self.me["ik_seed"], self.me["onion_seed"]))
        self._open_memory()

    # ------------------------------------------------------------ open / restart

    def _open_memory(self):
        self.tofu = core_entry.TofuQueue(clock=lambda: self.now)
        self.lnk = core_entry._build_link(self.store, self.tofu)
        self.out = core_entry._build_outgoing(self.store)
        self.admits = []
        orig = self.lnk._pending.admit

        def admit(*a, **k):
            r = orig(*a, **k)
            self.admits.append(r)
            return r
        self.lnk._pending.admit = admit
        self.reqs = {}          # nonce -> REQ_CONTACT bytes admitted
        self.accepted = {}      # nonce -> keys of the accepted RES_CONTACT
        own = ed25519_lib.public_from_seed(self.store.node_seeds()[0])
        if own != self.me["ik"]:
            raise RuntimeError("node seeds: not the IK of the specification")
        self.own_ik = own

    def restart(self):
        self.out.close()
        self.tofu.cancel_all()
        self.store.close()
        self.store = storage.KeyStore.open(self.path, PASSWORD)
        self._open_memory()

    # ------------------------------------------------------------ helpers

    def msg_label(self, mid):
        mid = bytes(mid)
        for label, i, _t in self.spec.msgs:
            if i == mid:
                return label
        return mid.hex()

    def peer_label(self, ik):
        ik = bytes(ik)
        for k, n in self.spec.nodes.items():
            if n["ik"] == ik:
                return k
        return ik.hex()

    def _events(self, items):
        """The event codes of the step (protocol security events and the TOFU events of the link)."""
        return [c for (name, c) in items
                if name == "myrtana.protocol" or c in _LINK_EV]

    def _link_codes(self, items):
        return [c for (name, c) in items if name == "myrtana.link" and c in _LINK_RES]

    @staticmethod
    def _code(d):
        return "%s/%s" % (d.action.value, d.reason.value)

    # ------------------------------------------------------------ operations

    def apply(self, op, t, incoming=None):
        """(res, events, [frame bytes]) of one step."""
        _CURRENT[0] = self.drbg
        self.now = t
        self.log.take()
        fn = getattr(self, "op_" + op["op"])
        res, out = fn(op, t, incoming)
        return res, self._events(self.log.take()), out

    def op_REQ_CONTACT(self, op, t, _incoming):
        nonce = op["nonce"]
        self.lnk._node.open_request(pa.KIND_REQ_CONTACT, nonce, None, t)
        sig = ed25519_lib.sign(self.me["ik_seed"], wire.signed_req_contact(self.own_ik, t, nonce))
        data = (bytes([wire.VER, wire.T_REQ_CONTACT]) + self.own_ik + t.to_bytes(8, "big")
                + nonce + sig)
        if len(data) != wire.REQ_CONTACT_LEN:
            raise RuntimeError("REQ_CONTACT length")
        return "OPEN", [data]

    def op_DELIVER(self, op, t, incoming):
        if incoming is None:
            return "NO_FRAME", []
        ty = incoming[1] if len(incoming) > 1 else None
        if ty == wire.T_REQ_CONTACT:
            return self._deliver_req_contact(incoming, t)
        if ty == wire.T_RES_CONTACT:
            return self._deliver_res_contact(incoming, t)
        if ty == wire.T_DATA_ENVELOPE:
            return self._deliver_envelope(incoming, t)
        if ty == wire.T_ACK_BUNDLE:
            return self._deliver_ack(incoming, t)
        return "DROP_TYPE", []

    def _deliver_req_contact(self, data, t):
        self.admits.clear()
        self.lnk.route(data, t)
        codes = self._link_codes(self.log.items)
        for c in codes:
            if c != "PENDING_ADMIT":
                return c, []
        if "PENDING_ADMIT" in codes and self.admits:
            p = wire.parse_req_contact(bytes(data))
            self.reqs[p.nonce_a] = bytes(data)
            return "PENDING_ADMIT/%s" % self.admits[-1].value, []
        # check_req_contact refused without a link code (not expected: the link logs it)
        return "DROP/UNKNOWN", []

    def _deliver_res_contact(self, data, t):
        d = self.lnk.route(data, t)
        if d.accepted and d.packet is not None:
            self.accepted[bytes(d.packet.nonce_a)] = bytes(d.packet.keys)
        return self._code(d), []

    def _deliver_envelope(self, data, t):
        d = self.lnk.route(data, t)
        if d is None:
            codes = self._link_codes(self.log.items)
            return (codes[0] if codes else "DROP/UNKNOWN"), []
        res = self._code(d)
        if d.plaintext is not None:
            res += " text=" + bytes(d.plaintext).decode("utf-8", "replace")
        reply = core_entry._reply_bytes(d, self.lnk, data)
        return res, ([reply] if reply is not None else [])

    def _deliver_ack(self, data, t):
        d = self.lnk.route(data, t)
        res = self._code(d)
        sent = 0
        try:
            msg_id = wire.parse_ack_bundle(bytes(data)).msg_id
        except wire.ParseError:
            msg_id = None
        if msg_id is not None:
            rec = self.out.protocol.get_outbound(msg_id)
            if rec is not None and rec.status == STATUS_CLOSED:
                # core_entry._reply_in_node: CLOSED -> send_queue_delete WITHOUT checking the result,
                # then DELIVERED, forget, SEND_SENT unconditionally (also on a repeated ACK)
                self.store.send_queue_delete(rec.peer_ik, msg_id)
                core_entry._message_delivered_in_node(self.store, rec.peer_ik, msg_id)
                self.out.forget(msg_id)
                sent = 1
        return "%s sent=%d" % (res, sent), []

    def op_ACCEPT_CONTACT(self, op, t, _incoming):
        nonce = op["nonce"]
        req = self.reqs.get(nonce)
        if req is None:
            return "NO_REQUEST", []
        seed = bytes(self.store.node_seeds()[0])
        d = pbc.issue_res_contact(self.lnk._node, self.store, self.own_ik, seed, req, t)
        if d.action is pa.Action.ACCEPT:
            self.lnk.pending.remove(nonce)
            self.reqs.pop(nonce, None)
            return self._code(d), [d.packet.response]
        return self._code(d), []

    def op_TOFU_ANSWER(self, op, t, _incoming):
        pending = self.tofu.pending()["request"]
        if pending is None:
            return "NO_TOFU", []
        ik_b, packet = self.tofu.take(pending["id"])
        if not op["accept"]:
            self.lnk.reject_res_contact(packet)
            return "false", []
        d = self.lnk.confirm_res_contact(packet, ik_b, t)
        ok = d is not None and d.action is pa.Action.ACCEPT
        if ok and d.packet is not None:
            self.accepted[bytes(d.packet.nonce_a)] = bytes(d.packet.keys)
        return ("true" if ok else "false"), []

    def op_CONFIRM_KNOWN(self, op, t, _incoming):
        d = self.lnk._node.confirm_res_contact(self.pe["ik"], t)
        if d.accepted and d.packet is not None:
            self.accepted[bytes(d.packet.nonce_a)] = bytes(d.packet.keys)
        return self._code(d), []

    def op_PIN(self, op, t, _incoming):
        nonce = op["nonce"]
        keys = self.accepted.get(nonce)
        if keys is None:
            return "NOT_ACCEPTED", []
        entries = [(keys[i:i + 4], keys[i + 4:i + 36]) for i in range(0, wire.KEYS_LEN, 36)]
        with self.store.transaction():
            self.store.address_book_add(self.pe["ik"], self.pe["onion"], self.pe["name"], t)
            self.store.alice_store_pool(self.pe["ik"], nonce, entries, t)
        return "OK", []

    def op_ENQUEUE(self, op, t, _incoming):
        code = core_entry._enqueue_in_node(
            self.store, self.out, self.pe["ik"], op["msg_id"], t, op["text"].encode("utf-8"))
        return ("QUEUED" if code is None else code), []

    def op_PUMP(self, op, t, _incoming):
        r = core_entry._next_in_node(self.store, self.out, self.pe["ik"], t)
        code = r[0]
        if code == "SEND":
            return "SEND " + self.msg_label(r[1]), [r[3]]
        if code is None:
            return "EMPTY", []
        if code == core_entry.SEND_QUEUED_TERMINAL:
            return "TERMINAL", []
        if code == core_entry.SEND_QUEUED_NO_KEYS:
            return "NO_KEYS " + self.msg_label(r[1]), []
        return "%s %s" % (code, self.msg_label(r[1])), []

    def op_RESTART(self, op, t, _incoming):
        self.restart()
        return "RESTARTED", []

    # ------------------------------------------------------------ the state

    def state(self):
        db = self.store.protocol_a_db()

        def count(table):
            return db.execute("SELECT COUNT(*) FROM %s" % table).fetchone()[0]

        def by_status(table, statuses):
            got = dict(db.execute(
                "SELECT status, COUNT(*) FROM %s GROUP BY status" % table).fetchall())
            return {s: got.get(s, 0) for s in statuses}

        st = collections.OrderedDict()
        st["contacts"] = count("contacts")
        st["prekeys"] = by_status("prekeys", ["ACTIVE", "DEPRECATED", "USED"])
        st["pool"] = by_status("alice_pool", ["AVAILABLE", "DEPRECATED", "USED"])
        st["rx_epochs"] = [
            [self.peer_label(c), bytes(e).hex(), n] for c, e, n in db.execute(
                "SELECT contact_id, epoch_id, last_msg_index FROM epoch_keys "
                "ORDER BY contact_id, epoch_id").fetchall()]
        tx = self.out.epochs._state.get(self.pe["ik"])
        st["tx_epoch"] = None if tx is None else [bytes(tx[0]).hex(), tx[1]]
        st["messages"] = [
            [self.peer_label(c), self.msg_label(m), d, s] for c, m, d, s in db.execute(
                "SELECT contact_ik, msg_id, direction, status FROM messages "
                "ORDER BY contact_ik, msg_id").fetchall()]
        st["queue"] = [
            [self.peer_label(c), self.msg_label(m), s] for c, m, s in db.execute(
                "SELECT contact_id, msg_id, status FROM send_queue "
                "ORDER BY contact_id, msg_id").fetchall()]
        st["outbound"] = [
            [self.msg_label(m), self.peer_label(p), s] for m, p, s in db.execute(
                "SELECT msg_id, peer_ik, status FROM outbound_pending ORDER BY msg_id").fetchall()]
        st["pending"] = collections.OrderedDict(
            (label, 1 if self.store.pending_get(n) is not None else 0)
            for (label, owner, n) in self.spec.nonces if owner == self.side)
        st["phr"] = count("pending_hard_reset")
        st["nonce_cache"] = count("nonce_cache")
        st["rejected"] = count("rejected_contacts")
        st["msg_ids"] = count("msg_id_cache")
        st["tofu_q"] = len(self.tofu._items)
        st["pc"] = len(self.lnk.pending)
        return st

    def state_json(self):
        return dumps(self.state())

    def close(self):
        self.out.close()
        self.store.close()


# ------------------------------------------------------------------------------ the driver


def make_op(spec, step):
    op = {"op": step["op"]}
    if step.get("nonce") is not None:
        op["nonce"] = spec.nonce(step["nonce"])
    if step.get("msg") is not None:
        op["msg_id"], op["text"] = spec.msg(step["msg"])
    if "accept" in step:
        op["accept"] = step["accept"]
    return op


def check_expect(n, step, res, ev, frames):
    e = step["expect"]
    m = []
    if res != e["res"]:
        m.append("step %d %s: res %r, expected %r" % (n, step["op"], res, e["res"]))
    if ev != e["ev"]:
        m.append("step %d %s: ev %r, expected %r" % (n, step["op"], ev, e["ev"]))
    got = [[frame_type_name(f.data), f.dst, len(f.data)] for f in frames]
    if got != e["out"]:
        m.append("step %d %s: out %r, expected %r" % (n, step["op"], got, e["out"]))
    return m


def run_steps(spec, sc, steps, nodes):
    """Plays `steps` over a new Loopback; returns (journal lines, mismatches)."""
    wire_ = Loopback()
    journal, mismatches = [], []
    for i, step in enumerate(steps):
        n = i + 1
        side = step["node"]
        t = spec.t0 + step["t"]
        incoming = None
        emitted = []
        opname = step["op"]
        if opname == "DUPLICATE":
            f = wire_.duplicate_head(side)
            if f is None:
                res = "NO_FRAME"
            else:
                emitted.append(f)
                res = "DUPLICATED"
            ev = []
        elif opname == "LOSE":
            incoming = wire_.take(side)
            res, ev = ("LOST" if incoming is not None else "NO_FRAME"), []
        else:
            if opname == "DELIVER":
                incoming = wire_.take(side)
            res, ev, out = nodes[side].apply(
                make_op(spec, step), t, None if incoming is None else incoming.data)
            for data in out:
                emitted.append(wire_.send(side, other(side), data))
        mismatches.extend(check_expect(n, step, res, ev, emitted))
        line = collections.OrderedDict()
        line["sc"] = sc
        line["n"] = n
        line["op"] = opname
        line["node"] = side
        line["t"] = step["t"]
        line["in"] = None if incoming is None else incoming.journal()
        line["res"] = res
        line["ev"] = ev
        line["out"] = [f.journal() for f in emitted]
        line["wire"] = collections.OrderedDict(
            [("A", wire_.waiting("A")), ("B", wire_.waiting("B"))])
        line["A"] = nodes["A"].state()
        line["B"] = nodes["B"].state()
        journal.append(dumps(line))
    return journal, mismatches


def run_all(spec, out_path):
    log = _install_log()
    _install_draws()
    lines, mismatches = [], []
    for sid in spec.order:
        with tempfile.TemporaryDirectory() as tmp:
            nodes = {s: PyNode(s, spec, tmp, log) for s in ("A", "B")}
            try:
                j, m = run_steps(spec, sid, spec.steps_of(sid), nodes)
            finally:
                for nd in nodes.values():
                    nd.close()
        lines.extend(j)
        mismatches.extend("%s: %s" % (sid, x) for x in m)
    with open(out_path, "wb") as fh:
        fh.write(("\n".join(lines) + "\n").encode("ascii"))
    for x in mismatches:
        sys.stderr.write(x + "\n")
    return 3 if mismatches else 0


# ------------------------------------------------------------------------------ serve (mixed run)


def _h(s):
    return "-" if s is None else s.encode("utf-8").hex()


def _u(h):
    return None if h == "-" else bytes.fromhex(h).decode("utf-8")


def serve(side, workdir):
    spec = Spec(SPEC_PATH)
    log = _install_log()
    _install_draws()
    node = PyNode(side, spec, workdir, log)
    out = sys.stdout
    for raw in sys.stdin:
        parts = raw.rstrip("\n").split("\t")
        try:
            if parts[0] == "STATE":
                out.write("OK\t%s\n" % _h(node.state_json()))
            elif parts[0] == "APPLY":
                _c, op, t, nonce, msg_id, text, accept, incoming = parts
                o = {"op": op}
                if nonce != "-":
                    o["nonce"] = bytes.fromhex(nonce)
                if msg_id != "-":
                    o["msg_id"] = bytes.fromhex(msg_id)
                    o["text"] = _u(text)
                if accept != "-":
                    o["accept"] = accept == "1"
                data = None if incoming == "-" else bytes.fromhex(incoming)
                res, ev, frames = node.apply(o, int(t), data)
                out.write("OK\t%s\t%s\t%s\t%s\n" % (
                    _h(res), ",".join(ev) if ev else "-",
                    ",".join(f.hex() for f in frames) if frames else "-",
                    _h(node.state_json())))
            else:
                out.write("ERR\t%s\n" % _h("unknown request"))
        except Exception as e:  # noqa: BLE001 - reported to the driver, which fails the step
            import traceback
            traceback.print_exc(file=sys.stderr)
            out.write("ERR\t%s\n" % _h("%s: %s" % (type(e).__name__, e)))
        out.flush()
    node.close()
    return 0


def main(argv):
    if len(argv) == 3 and argv[1] == "run":
        return run_all(Spec(SPEC_PATH), argv[2])
    if len(argv) == 4 and argv[1] == "serve" and argv[2] in ("A", "B"):
        return serve(argv[2], argv[3])
    sys.stderr.write(__doc__.split("Environment")[0])
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
