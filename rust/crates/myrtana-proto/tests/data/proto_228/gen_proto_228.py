"""Task 228 (step 5.6): the Python reference for the Rust tests of the routing, the limits and the
time windows (myrtana_proto::link).

Usage:  python -B -I gen_proto_228.py <dir-with-crypto-v2> <output.json>

<dir-with-crypto-v2> is the format 2 Python tree (link.py, transport.py, wire.py, ...). Synthetic
data only. The script drives the real link.ReqContactRateLimiter, transport.peek_type and
link.Link (with fake node / bob / pending objects: the fakes only record the call and return a
prepared outcome) and writes the results as strings. The Rust test replays the same data.

Sections of the output:
  constants   the numeric constants of link.py and the event codes
  limiter     scenarios of ReqContactRateLimiter: ops -> "ok" | "b:0|b:1" | "i:<n>" | "err:<text>"
  peek        peek_type of byte strings -> int | null
  route       Link.route of byte strings -> "<handler>" | "none"; events of the logger myrtana.link
  envelope    Link.route of DATA_ENVELOPE: handler called, is_known calls, events
  gate        Link._req_contact (through Link.route) step by step: event, admit call, limiter state
  error       Link.error_reply with a deterministic fake err_signer

The fake err_signer: sig[i] = (msg[i mod len(msg)] + i + sum(msg)) mod 256, 64 bytes (a Rust test
has no SHA-512; the Rust test repeats this function). Python values True/1 for typed parameters are
not carried over: the Rust types are strict.
"""
import hashlib
import json
import logging
import sys

V2, OUT = sys.argv[1], sys.argv[2]
sys.path.insert(0, V2)
import link  # noqa: E402
import protocol_a as pa  # noqa: E402
import transport  # noqa: E402
import wire  # noqa: E402


def sha(s):
    return hashlib.sha256(s.encode()).digest()


def ik(name):
    """32-byte IK by the name; S31 / L33 / E0 are the wrong lengths."""
    if name == "S31":
        return sha("proto228-ik-S")[:31]
    if name == "L33":
        return sha("proto228-ik-L") + b"\x00"
    if name == "E0":
        return b""
    return sha("proto228-ik-" + name)


def nonce(n):
    return sha("proto228-nonce-" + str(n))


# ------------------------------------------------------------------ the logger myrtana.link
class Capture(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.events = []

    def emit(self, record):
        msg = record.getMessage()
        assert msg.startswith("link: "), msg
        self.events.append(msg[len("link: "):])


CAP = Capture()
_lg = logging.getLogger("myrtana.link")
_lg.setLevel(logging.DEBUG)
_lg.propagate = False
_lg.addHandler(CAP)


def take_events():
    ev = list(CAP.events)
    CAP.events.clear()
    return ev


# ------------------------------------------------------------------ constants
constants = {
    "REQ_CONTACT_INTERVAL_MS": link.REQ_CONTACT_INTERVAL_MS,
    "REQ_CONTACT_NODE_QUOTA": link.REQ_CONTACT_NODE_QUOTA,
    "REQ_CONTACT_NODE_WINDOW_S": link.REQ_CONTACT_NODE_WINDOW_S,
    "REQ_CONTACT_RATE_MAX_ENTRIES": link.REQ_CONTACT_RATE_MAX_ENTRIES,
    "TOFU_TIMEOUT_S": int(link.TOFU_TIMEOUT_S),
    "DROP_TYPE": link.DROP_TYPE,
    "DROP_UNKNOWN_IK": link.DROP_UNKNOWN_IK,
    "DROP_CONTACT_REJECTED": link.DROP_CONTACT_REJECTED,
    "DROP_KNOWN_CONTACT": link.DROP_KNOWN_CONTACT,
    "DROP_RATE_LIMIT": link.DROP_RATE_LIMIT,
    "DROP_NODE_QUOTA": link.DROP_NODE_QUOTA,
    "PENDING_ADMIT": link.PENDING_ADMIT,
    "TOFU_PENDING": link.TOFU_PENDING,
    "TOFU_QUEUE_REFUSED": link.TOFU_QUEUE_REFUSED,
    "ERR_REPLY_FAILED": link.ERR_REPLY_FAILED,
}
assert link.TOFU_TIMEOUT_S == int(link.TOFU_TIMEOUT_S)
# protocol_a.PendingAdmit values and the set that spends the limit
admit_values = {m.name: m.value for m in pa.PendingAdmit}
admit_accepted = sorted(m.value for m in link._ADMIT_ACCEPTED)

# ------------------------------------------------------------------ 1. the limiter
D = link.REQ_CONTACT_INTERVAL_MS
BIG = 1_000_000_000


def run_limiter(ops):
    """Execute ops on the real limiter; the result string of every op."""
    lim = None
    res = []
    for op in ops:
        name, args = op[0], op[1:]
        try:
            if name == "new":
                lim = link.ReqContactRateLimiter(
                    args[0], node_quota=args[1], node_window_ms=args[2], max_entries=args[3])
                r = "ok"
            elif name == "new_default":
                lim = link.ReqContactRateLimiter()
                r = "ok"
            elif name in ("ik_allowed", "allowed", "record", "allow"):
                v = getattr(lim, name)(bytes.fromhex(args[0]), args[1])
                r = "ok" if v is None else ("b:1" if v else "b:0")
            elif name == "node_allowed":
                r = "b:1" if lim.node_allowed(args[0]) else "b:0"
            elif name == "node_count":
                r = "i:%d" % lim.node_count(args[0])
            elif name == "len":
                r = "i:%d" % len(lim)
            elif name == "clear":
                lim.clear()
                r = "ok"
            else:
                raise AssertionError(name)
        except ValueError as e:
            r = "err:" + str(e)
        res.append(r)
    return res


limiter = []


def lscenario(name, ops):
    limiter.append({"name": name, "ops": ops, "res": run_limiter(ops)})


def H(n):
    return ik(n).hex()


# constructor: the order of the checks and the texts
for i, params in enumerate([
    (0, 1, 1, 1), (-1, 1, 1, 1), (1, 0, 1, 1), (1, -1, 1, 1), (1, 1, 0, 1), (1, 1, -1, 1),
    (1, 1, 1, 0), (1, 1, 1, -1), (0, 0, 0, 0), (-1, -1, -1, -1), (1, 0, 0, 0), (1, 1, 0, 0),
    (1, 1, 1, 0), (1, 1, 1, 1), (2**31, 2**31, 2**31, 2**31),
]):
    lscenario("new_%d" % i, [["new", *params]])

# the defaults
ops = [["new_default"]]
for i in range(20):
    ops.append(["record", H("N%d" % i), 1000 + i])
ops += [["len"], ["node_count", 1000 + 19], ["node_allowed", 1000 + 19],
        ["node_count", 1000 + 3600000 - 1], ["node_allowed", 1000 + 3600000 - 1],
        ["node_count", 1000 + 3600000], ["node_allowed", 1000 + 3600000],
        ["node_count", 1001 + 3600000], ["node_allowed", 1001 + 3600000],
        ["allowed", H("N0"), 1000 + 3600000 - 1], ["allowed", H("N0"), 1000 + 3600000],
        ["allowed", H("Z"), 1000 + 3600000 - 1], ["allowed", H("Z"), 1000 + 3600000],
        ["ik_allowed", H("N0"), 1000 + 3600000 - 1], ["ik_allowed", H("N0"), 1000 + 3600000],
        ["ik_allowed", H("Z"), 0]]
lscenario("defaults_quota20", ops)
ops = [["new_default"], ["record", H("A"), 0], ["len"], ["ik_allowed", H("A"), D - 1],
       ["ik_allowed", H("A"), D], ["ik_allowed", H("A"), D + 1], ["node_count", D - 1],
       ["node_count", D]]
lscenario("defaults_boundary", ops)
# 4097 distinct IKs under the default max_entries (4096): the oldest is evicted
ops = [["new_default"]]
for i in range(4097):
    ops.append(["record", H("M%d" % i), i])
ops += [["len"], ["ik_allowed", H("M0"), 4096], ["ik_allowed", H("M1"), 4096],
        ["ik_allowed", H("M4096"), 4096]]
lscenario("defaults_max_entries_4096", ops)

# the per-IK boundary
ops = [["new", D, 100, D, 100], ["record", H("A"), 10],
       ["ik_allowed", H("A"), 10], ["ik_allowed", H("A"), D + 9], ["ik_allowed", H("A"), D + 10],
       ["ik_allowed", H("A"), D + 11], ["ik_allowed", H("A"), 0], ["ik_allowed", H("B"), 0],
       ["allowed", H("A"), D + 9], ["allowed", H("A"), D + 10], ["len"]]
lscenario("ik_boundary_hour", ops)
ops = [["new", 1, 100, 100, 100], ["record", H("A"), 5], ["ik_allowed", H("A"), 4],
       ["ik_allowed", H("A"), 5], ["ik_allowed", H("A"), 6], ["ik_allowed", H("A"), 7],
       ["len"], ["record", H("A"), 5], ["len"], ["record", H("A"), 6], ["len"],
       ["record", H("B"), 100], ["len"], ["ik_allowed", H("A"), 100]]
lscenario("interval_1", ops)
ops = [["new", 7, 100, 100, 100], ["record", H("A"), 0], ["ik_allowed", H("A"), 6],
       ["ik_allowed", H("A"), 7], ["ik_allowed", H("A"), 8]]
lscenario("interval_7_t0", ops)

# the node-wide window: a mark counts while t < mark + window
ops = [["new", BIG, 1, 10, 100], ["node_allowed", 0], ["node_count", 0], ["record", H("A"), 100],
       ["node_count", 50], ["node_count", 100], ["node_count", 109], ["node_count", 110],
       ["node_count", 111], ["node_allowed", 50], ["node_allowed", 100], ["node_allowed", 109],
       ["node_allowed", 110], ["allowed", H("B"), 109], ["allowed", H("B"), 110],
       ["allowed", H("A"), 110], ["len"]]
lscenario("node_window_boundary_quota1", ops)
ops = [["new", BIG, 1, 1, 100], ["record", H("A"), 7], ["node_count", 7], ["node_count", 8],
       ["node_allowed", 7], ["node_allowed", 8], ["node_allowed", 6]]
lscenario("node_window_1", ops)
ops = [["new", BIG, 3, 10, 100], ["record", H("A"), 100], ["record", H("B"), 105],
       ["record", H("C"), 108], ["node_count", 108], ["node_allowed", 108],
       ["node_count", 109], ["node_count", 110], ["node_allowed", 110],
       ["node_count", 114], ["node_count", 115], ["node_count", 117], ["node_count", 118],
       ["node_allowed", 118], ["allow", H("D"), 108], ["allow", H("D"), 110], ["node_count", 110]]
lscenario("node_window_quota3", ops)
# the node deque is bounded by the quota: the oldest mark is dropped
ops = [["new", BIG, 2, 100, 10], ["record", H("A"), 1], ["record", H("B"), 2],
       ["node_count", 100], ["record", H("C"), 3], ["node_count", 100], ["node_count", 101],
       ["node_count", 102], ["node_count", 103], ["node_allowed", 100], ["node_allowed", 102],
       ["node_allowed", 103], ["len"]]
lscenario("node_deque_maxlen", ops)
# quota 1: re-record of the same IK, a mark from the past
ops = [["new", BIG, 1, 50, 10], ["record", H("A"), 100], ["record", H("A"), 90],
       ["node_count", 100], ["node_count", 139], ["node_count", 140], ["node_count", 149],
       ["node_count", 150], ["len"], ["ik_allowed", H("A"), 100]]
lscenario("node_quota1_past_mark", ops)

# the size bound max_entries = 1, 2, 3: the oldest mark is evicted first
for me in (1, 2, 3):
    ops = [["new", BIG, 100, BIG, me]]
    for i, n in enumerate("ABCDE"):
        ops += [["record", H(n), 10 + i], ["len"]]
    for n in "ABCDE":
        ops.append(["ik_allowed", H(n), 20])
    lscenario("max_entries_%d" % me, ops)
# a repeated mark moves the IK to the end of the order
ops = [["new", BIG, 100, BIG, 2], ["record", H("A"), 1], ["record", H("B"), 2],
       ["record", H("A"), 3], ["len"], ["record", H("C"), 4], ["len"],
       ["ik_allowed", H("A"), 5], ["ik_allowed", H("B"), 5], ["ik_allowed", H("C"), 5]]
lscenario("max_entries_move_to_end", ops)
ops = [["new", BIG, 100, BIG, 3], ["record", H("A"), 1], ["record", H("B"), 2],
       ["record", H("C"), 3], ["record", H("B"), 4], ["record", H("D"), 5],
       ["ik_allowed", H("A"), 6], ["ik_allowed", H("B"), 6], ["ik_allowed", H("C"), 6],
       ["ik_allowed", H("D"), 6], ["len"], ["record", H("E"), 6], ["ik_allowed", H("C"), 7],
       ["ik_allowed", H("B"), 7], ["ik_allowed", H("D"), 7], ["ik_allowed", H("E"), 7], ["len"]]
lscenario("max_entries_3_reorder", ops)

# _expire: only the old marks at the front are deleted
ops = [["new", 10, 100, 100, 100], ["record", H("A"), 0], ["record", H("B"), 5], ["len"],
       ["record", H("C"), 14], ["len"], ["record", H("D"), 15], ["len"],
       ["record", H("E"), 20], ["len"], ["record", H("F"), 100], ["len"]]
lscenario("expire_front", ops)
ops = [["new", 10, 100, 100, 100], ["record", H("A"), 100], ["record", H("B"), 50], ["len"],
       ["record", H("C"), 105], ["len"], ["ik_allowed", H("B"), 105], ["ik_allowed", H("A"), 105],
       ["record", H("D"), 110], ["len"], ["record", H("E"), 111], ["len"],
       ["record", H("F"), 500], ["len"]]
lscenario("expire_broken_order", ops)
ops = [["new", 10, 100, 100, 100], ["record", H("A"), 5], ["record", H("A"), 5], ["len"],
       ["record", H("B"), 14], ["len"], ["record", H("B"), 15], ["len"]]
lscenario("expire_same_time", ops)
# the time goes back: nothing is deleted, the old mark still blocks
ops = [["new", 10, 100, 100, 100], ["record", H("A"), 100], ["record", H("B"), 3], ["len"],
       ["ik_allowed", H("A"), 3], ["ik_allowed", H("B"), 3], ["ik_allowed", H("B"), 12],
       ["ik_allowed", H("B"), 13]]
lscenario("time_back", ops)

# allow = allowed + record; clear
ops = [["new", 100, 2, 1000, 10], ["allow", H("A"), 10], ["allow", H("A"), 11],
       ["allow", H("B"), 12], ["allow", H("C"), 13], ["len"], ["node_count", 13],
       ["allow", H("C"), 1012], ["len"], ["allow", H("A"), 110], ["len"],
       ["clear"], ["len"], ["node_count", 13], ["allow", H("A"), 11], ["len"]]
lscenario("allow_wrapper", ops)
ops = [["new", 100, 1, 1000, 10], ["allow", H("A"), 10], ["allow", H("B"), 11], ["len"],
       ["clear"], ["allowed", H("A"), 10], ["allowed", H("B"), 11], ["record", H("A"), 0]]
lscenario("allow_node_quota_then_clear", ops)

# the refusals: IK_A first, then the time (verbatim texts)
ops = [["new", 10, 2, 10, 10]]
for n in ("S31", "L33", "E0", "A"):
    for t in (-1, 0):
        for m in ("ik_allowed", "allowed", "record", "allow"):
            ops.append([m, H(n), t])
ops += [["node_allowed", -1], ["node_count", -1], ["node_allowed", 0], ["node_count", 0],
        ["len"], ["record", H("A"), 0], ["record", H("A"), -1], ["len"],
        ["ik_allowed", H("A"), -1], ["allowed", H("A"), -1], ["node_count", 0]]
lscenario("errors", ops)

# a seeded pseudo-random walk over small parameters
_seed = [228]


def rnd(n):
    _seed[0] = (_seed[0] * 6364136223846793005 + 1442695040888963407) % (1 << 64)
    return (_seed[0] >> 33) % n


for k in range(60):
    p = [(1, 2, 3, 5)[rnd(4)], (1, 2, 3)[rnd(3)], (1, 4, 7, 12)[rnd(4)], (1, 2, 3)[rnd(3)]]
    ops = [["new", *p]]
    t = 10 + rnd(5)
    for _ in range(40):
        r = rnd(10)
        if r < 6:
            t += rnd(4)
        elif r < 8:
            t = max(0, t - rnd(6))
        else:
            t += rnd(12)
        n = "ABCDE"[rnd(5)]
        m = ("ik_allowed", "allowed", "record", "allow", "node_allowed", "node_count", "len")[rnd(7)]
        if m in ("node_allowed", "node_count"):
            ops.append([m, t])
        elif m == "len":
            ops.append([m])
        else:
            ops.append([m, H(n), t])
    lscenario("random_%d" % k, ops)


# ------------------------------------------------------------------ packets
def hdr(t):
    return bytes([wire.VER, t])


def env_bytes(ik_s, flags=0, payload_len=16, ver=wire.VER, ptype=0, msg_index=1, epoch="E",
              key_id=7):
    h = (bytes([ver, ptype]) + ik_s + sha("proto228-epoch-" + epoch)[:16]
         + msg_index.to_bytes(2, "big") + sha("proto228-msg-" + epoch)[:16]
         + (1234567).to_bytes(8, "big") + bytes([flags]))
    payload = bytearray(sha("proto228-payload")[:1] * payload_len)
    if flags & 1 and payload_len >= 4:
        payload[0:4] = key_id.to_bytes(4, "big")
    return h + bytes(payload) + bytes([0x5A]) * 64


def req_contact_bytes(ik_a, created, nonce_a):
    return hdr(wire.T_REQ_CONTACT) + ik_a + created.to_bytes(8, "big") + nonce_a + bytes([0x77]) * 64


def req_bundle_bytes(ik_a, ik_b, created, nonce_a):
    return (hdr(wire.T_REQ_BUNDLE) + ik_a + ik_b + created.to_bytes(8, "big") + nonce_a
            + bytes([0]) + bytes([0x66]) * 64)


# ------------------------------------------------------------------ fakes
class FakeNode:
    own_ik = ik("NODE")

    def __init__(self):
        self.calls = []
        self.rc = None            # the prepared Decision for check_req_contact

    def accept_res_bundle(self, data, t, store):
        self.calls.append("accept_res_bundle")

    def check_ack_bundle(self, data, t, store):
        self.calls.append("check_ack_bundle")

    def receive_envelope(self, data, t, store):
        self.calls.append("receive_envelope")

    def check_req_contact(self, data, t):
        self.calls.append("check_req_contact")
        return self.rc if self.rc is not None else pa.Decision(pa.Action.DROP, pa.Reason.BAD_SIGNATURE)

    def check_res_contact(self, data, t, tofu_confirm=None):
        self.calls.append("check_res_contact")

    def check_error(self, data, t):
        self.calls.append("check_error")


class FakeBob:
    def __init__(self, node):
        self.node = node

    def handle_req_bundle(self, data, t, is_known):
        self.node.calls.append("handle_req_bundle")


class FakePending:
    def __init__(self):
        self.calls = []
        self.result = pa.PendingAdmit.ADDED

    def admit(self, ik_a, nonce_a, created_at, received_at):
        self.calls.append((nonce_a, created_at, received_at))
        return self.result


# ------------------------------------------------------------------ 2. peek_type and route
ALL = [bytes([wire.VER, t]) + b"\x00" * 3 for t in range(256)]
peek = []
for d in ALL:
    peek.append([d.hex(), transport.peek_type(d)])
for d in (b"", b"\x02", b"\x02\x01", b"\x02\x00", b"\x02\x14", b"\x02\x15", b"\x01\x01",
          b"\x00\x01", b"\x03\x01", b"\xff\x01", b"\x01", b"\x00", b"\x02\x04" + b"\xff" * 200,
          b"\x01\x04\x04"):
    peek.append([d.hex(), transport.peek_type(d)])
for t in (0, 1, 2, 3, 4, 5, 0x10, 0x11, 0x12, 0x13, 0x14):
    peek.append([(bytes([0x03, t]) + b"x" * 8).hex(), transport.peek_type(bytes([3, t]) + b"x" * 8)])

route = []


def run_route(data, t=1000, known=True):
    node = FakeNode()
    lk = link.Link(node=node, store=object(), bob=FakeBob(node), is_known=lambda i: known)
    take_events()
    r = lk.route(data, t)
    assert r is None
    ev = take_events()
    return (node.calls[0] if node.calls else "none"), ev


for d in ALL[:0x16] + [ALL[0x20], ALL[0xFF], b"", b"\x02", b"\x03\x01", b"\x01\x04"]:
    h, ev = run_route(d)
    route.append({"data": d.hex(), "handler": h, "events": ev})
for t in (0x00, 0x04):
    d = bytes([0x01, t]) + b"\x00" * 5
    h, ev = run_route(d)
    route.append({"data": d.hex(), "handler": h, "events": ev})

# ------------------------------------------------------------------ 3. the envelope gate
envelope = []


def env_case(name, data, known):
    node = FakeNode()
    calls = []

    def is_known(i):
        calls.append(i.hex())
        return known

    lk = link.Link(node=node, store=object(), bob=FakeBob(node), is_known=is_known)
    take_events()
    r = lk.route(data, 5000)
    assert r is None
    ev = take_events()
    envelope.append({"name": name, "data": data.hex(), "known": known,
                     "handler": node.calls[0] if node.calls else "none",
                     "is_known_calls": calls, "events": ev})


IKS = ik("S")
env_case("known_plain", env_bytes(IKS), True)
env_case("unknown_plain", env_bytes(IKS), False)
env_case("known_epoch_init", env_bytes(IKS, flags=1, payload_len=52), True)
env_case("unknown_epoch_init", env_bytes(IKS, flags=1, payload_len=52), False)
env_case("known_big_payload", env_bytes(IKS, payload_len=1500), True)
env_case("unknown_big_payload", env_bytes(IKS, payload_len=1500), False)
env_case("malformed_short", env_bytes(IKS)[:156], True)
env_case("malformed_short_unknown", env_bytes(IKS)[:156], False)
env_case("min_len_ok", env_bytes(IKS, payload_len=16), True)
env_case("malformed_reserved_flags", env_bytes(IKS, flags=2), True)
env_case("malformed_reserved_flags_unknown", env_bytes(IKS, flags=3, payload_len=52), False)
env_case("malformed_epoch_init_short_payload", env_bytes(IKS, flags=1, payload_len=51), True)
env_case("epoch_init_min_payload", env_bytes(IKS, flags=1, payload_len=52), True)
env_case("malformed_header_only", env_bytes(IKS)[:77], False)
env_case("known_zero_ik", env_bytes(b"\x00" * 32), True)
env_case("unknown_zero_ik", env_bytes(b"\x00" * 32), False)

# ------------------------------------------------------------------ 4. the REQ_CONTACT gate
gate = []
ADMIT = {s: getattr(pa.PendingAdmit, s) for s in
         ("ADDED", "DUPLICATE", "REPLACED", "EVICTED", "DROPPED")}


def run_gate(name, lim, steps):
    node = FakeNode()
    pending = FakePending()
    limiter_ = link.ReqContactRateLimiter(lim[0], node_quota=lim[1], node_window_ms=lim[2],
                                          max_entries=lim[3])
    known_set = set()
    lk = link.Link(node=node, store=object(), bob=FakeBob(node),
                   is_known=lambda i: bytes(i) in known_set, pending=pending, limiter=limiter_)
    res = []
    for s in steps:
        ik_a = ik(s["ik"])
        known_set.clear()
        if s["known"]:
            known_set.add(ik_a)
        data = req_contact_bytes(ik_a, s["created"], nonce(s["nonce"]))
        if s["acc"]:
            node.rc = pa.Decision(pa.Action.ACCEPT, pa.Reason.OK, wire.parse_req_contact(data))
        else:
            node.rc = pa.Decision(pa.Action.DROP, pa.Reason.BAD_SIGNATURE)
        pending.result = ADMIT[s["admit"]]
        pending.calls.clear()
        node.calls.clear()
        take_events()
        try:
            r = lk.route(data, s["t"])
            assert r is None
            out = ",".join(take_events())
        except ValueError as e:
            take_events()
            out = "err:" + str(e)
        assert node.calls == ["check_req_contact"]
        if pending.calls:
            n, c, rcv = pending.calls[0]
            out += "|admit:%d,%d,%s" % (rcv, c, n[:4].hex())
        else:
            out += "|noadmit"
        out += "|n=%d,c=%d,ik=%d" % (len(limiter_), limiter_.node_count(max(s["t"], 0)),
                                      1 if limiter_.ik_allowed(ik_a, max(s["t"], 0)) else 0)
        res.append(out)
    rich = [dict(s, ik_hex=ik(s["ik"]).hex(), nonce_hex=nonce(s["nonce"]).hex()) for s in steps]
    gate.append({"name": name, "limiter": list(lim), "steps": rich, "res": res})


def st(t, ik_name="A", n=0, acc=True, known=False, admit="ADDED", created=777):
    return {"t": t, "ik": ik_name, "nonce": n, "acc": acc, "known": known, "admit": admit,
            "created": created}


DEF = (D, 20, 3600000, 4096)
run_gate("hour_limit", DEF, [
    st(1000), st(1001), st(1000 + D - 1), st(1000 + D), st(1000 + D, "B", 1),
    st(1000 + D + 1, "A", 2), st(1000 + 2 * D - 1, "A", 3), st(1000 + 2 * D, "A", 4)])
run_gate("admit_outcomes_spend", DEF, [
    st(100, "A", 0, admit="DUPLICATE"), st(101, "A", 1, admit="DROPPED"),
    st(102, "A", 2, admit="REPLACED"), st(103, "A", 3), st(200, "B", 4, admit="EVICTED"),
    st(201, "B", 5), st(300, "C", 6, admit="DUPLICATE"), st(301, "C", 7, admit="ADDED"),
    st(302, "C", 8)])
run_gate("known_contact", DEF, [
    st(100, "A", 0, known=True), st(101, "A", 1, known=True, admit="DROPPED"),
    st(102, "A", 2), st(103, "A", 3, known=True), st(104, "A", 4)])
run_gate("rejected_first", DEF, [
    st(100, "A", 0, acc=False), st(100, "A", 1, acc=False, known=True),
    st(101, "A", 2), st(102, "A", 3, acc=False), st(103, "A", 4, acc=False, known=True)])
run_gate("rejected_negative_time", DEF, [
    st(-1, "A", 0, acc=False), st(-1, "A", 1, known=True), st(-1, "A", 2), st(0, "A", 3),
    st(-5, "B", 4, known=True), st(-1, "B", 5, acc=False), st(0, "B", 6)])
Q = (D, 2, 10000, 100)
run_gate("node_quota", Q, [
    st(1000, "A", 0), st(1001, "B", 1), st(1002, "C", 2), st(1500, "A", 3), st(1500, "D", 4),
    st(10999, "C", 5), st(11000, "C", 6), st(11000, "D", 7), st(11001, "D", 8),
    st(11001, "E", 9), st(11001, "A", 10)])
run_gate("node_quota_not_spent_by_drop", Q, [
    st(1000, "A", 0, admit="DROPPED"), st(1001, "B", 1, admit="DUPLICATE"),
    st(1002, "C", 2), st(1003, "D", 3), st(1004, "E", 4), st(1005, "F", 5, admit="REPLACED"),
    st(11002, "F", 6), st(11003, "G", 7), st(11004, "H", 8)])
run_gate("node_quota_1_window_boundary", (D, 1, 5, 100), [
    st(100, "A", 0), st(101, "B", 1), st(104, "B", 2), st(105, "B", 3), st(106, "C", 4),
    st(109, "C", 5), st(110, "C", 6)])
run_gate("order_ik_before_node", (50, 1, 1000, 100), [
    st(10, "A", 0), st(20, "A", 1), st(20, "B", 2), st(59, "A", 3), st(60, "A", 4),
    st(61, "A", 5), st(1010, "B", 6)])
run_gate("negative_time", DEF, [
    st(-1, "A", 0), st(0, "A", 1), st(1, "A", 2), st(-1, "B", 3, known=True), st(-1, "B", 4)])
run_gate("max_entries_eviction", (BIG, 100, BIG, 2), [
    st(1, "A", 0), st(2, "B", 1), st(3, "A", 2), st(4, "C", 3), st(5, "B", 4), st(6, "A", 5),
    st(7, "C", 6), st(8, "D", 7), st(9, "A", 8), st(10, "E", 9, admit="EVICTED"),
    st(11, "E", 10), st(12, "B", 11)])
run_gate("interval_1_expire", (1, 3, 1000, 5), [
    st(10, "A", 0), st(10, "A", 1), st(11, "A", 2), st(11, "B", 3), st(11, "C", 4),
    st(12, "D", 5), st(1010, "D", 6), st(1011, "D", 7), st(1011, "E", 8)])

# ------------------------------------------------------------------ 5. error_reply
error = []


def fake_sig(msg):
    s = sum(msg) & 0xFF
    return bytes((msg[i % len(msg)] + i + s) & 0xFF for i in range(64))


def run_error(name, kind, action, packet_kind, own, signer, rl=None, packet_hex=None):
    """kind: bundle | envelope | none. packet_kind: reqbundle | envelope | ratelimited | none."""
    signed = []

    def make_signer():
        def ok(msg):
            signed.append(bytes(msg))
            return fake_sig(msg)

        def short(msg):
            signed.append(bytes(msg))
            return fake_sig(msg)[:63]

        def long_(msg):
            signed.append(bytes(msg))
            return fake_sig(msg) + b"\x00"

        def none(msg):
            signed.append(bytes(msg))
            return None

        def raising(msg):
            signed.append(bytes(msg))
            raise RuntimeError("signer failed")

        return {"ok": ok, "short63": short, "long65": long_, "none": none, "raise": raising,
                "absent": None}[signer]

    node = FakeNode()
    node.own_ik = own
    lk = link.Link(node=node, store=object(), bob=FakeBob(node), is_known=lambda i: True,
                   err_signer=make_signer())
    if packet_kind == "reqbundle":
        pkt = wire.parse_req_bundle(bytes.fromhex(packet_hex))
    elif packet_kind == "envelope":
        pkt = wire.parse_envelope(bytes.fromhex(packet_hex))
    elif packet_kind == "ratelimited":
        pkt = pa.RateLimited(nonce_a=bytes.fromhex(rl[0]), retry_after_s=rl[1],
                             ik_a=bytes.fromhex(rl[2]))
    else:
        pkt = None
    dec = None if kind == "none" else pa.Decision(pa.Action[action], pa.Reason.OK, pkt)
    take_events()
    out = lk.error_reply(dec, b"")
    ev = take_events()
    res = "none" if out is None else out.hex()
    error.append({"name": name, "kind": kind, "action": action, "packet_kind": packet_kind,
                  "packet": packet_hex, "rl": rl, "own": None if own is None else own.hex(),
                  "signer": signer, "res": res, "events": ev,
                  "signed": [s.hex() for s in signed]})


OWN = ik("NODE")
PEER = ik("PEER")
RB = req_bundle_bytes(PEER, OWN, 99999, nonce(1)).hex()
EN_PLAIN = env_bytes(PEER, msg_index=51, epoch="P").hex()
EN_INIT = env_bytes(PEER, flags=1, payload_len=60, msg_index=1, epoch="Q", key_id=0xDEADBEEF).hex()
RL = (nonce(2).hex(), 3600, ik("RLIK").hex())

ENV_ACTIONS = ["ACCEPT", "DROP", "REPLY_STALE", "REPLY_RATE_LIMITED", "REPLY_EXPIRED",
               "REPLY_EPOCH_EXCEEDED", "REPLY_KEY_LOST", "REPLY_ACK"]
for a in ENV_ACTIONS:
    run_error("envelope_%s_plain" % a, "envelope", a, "envelope", OWN, "ok", packet_hex=EN_PLAIN)
    run_error("envelope_%s_init" % a, "envelope", a, "envelope", OWN, "ok", packet_hex=EN_INIT)
    run_error("envelope_%s_nopacket" % a, "envelope", a, "none", OWN, "ok")
    run_error("bundle_%s_reqbundle" % a, "bundle", a, "reqbundle", OWN, "ok", packet_hex=RB)
    run_error("bundle_%s_ratelimited" % a, "bundle", a, "ratelimited", OWN, "ok", rl=RL)
    run_error("bundle_%s_nopacket" % a, "bundle", a, "none", OWN, "ok")
run_error("decision_none", "none", "DROP", "none", OWN, "ok")
for sg in ("absent", "short63", "long65", "none", "raise"):
    for a, pk, ph in (("REPLY_STALE", "reqbundle", RB), ("REPLY_EXPIRED", "envelope", EN_PLAIN),
                      ("REPLY_KEY_LOST", "envelope", EN_INIT)):
        run_error("signer_%s_%s" % (sg, a), "bundle" if pk == "reqbundle" else "envelope", a, pk,
                  OWN, sg, packet_hex=ph)
    run_error("signer_%s_ratelimited" % sg, "bundle", "REPLY_RATE_LIMITED", "ratelimited", OWN,
              sg, rl=RL)
    run_error("signer_%s_keylost_plain" % sg, "envelope", "REPLY_KEY_LOST", "envelope", OWN, sg,
              packet_hex=EN_PLAIN)
for nm, own in (("none", None), ("31", OWN[:31]), ("33", OWN + b"\x00"), ("empty", b"")):
    run_error("own_ik_%s_stale" % nm, "bundle", "REPLY_STALE", "reqbundle", own, "ok",
              packet_hex=RB)
    run_error("own_ik_%s_expired" % nm, "envelope", "REPLY_EXPIRED", "envelope", own, "ok",
              packet_hex=EN_PLAIN)
# retry_after_s at the edges of the 4-byte field
for v in (0, 1, 3600, 2**32 - 1, 2**32, 2**40):
    run_error("retry_after_%d" % v, "bundle", "REPLY_RATE_LIMITED", "ratelimited", OWN, "ok",
              rl=(RL[0], v, RL[2]))
# the field values at the edges of the envelope
for mi in (0, 1, 50, 51, 65535):
    run_error("epoch_exceeded_index_%d" % mi, "envelope", "REPLY_EPOCH_EXCEEDED", "envelope", OWN,
              "ok", packet_hex=env_bytes(PEER, msg_index=mi, epoch="X%d" % mi).hex())
for kid in (0, 1, 2**32 - 1):
    run_error("key_lost_key_id_%d" % kid, "envelope", "REPLY_KEY_LOST", "envelope", OWN, "ok",
              packet_hex=env_bytes(PEER, flags=1, payload_len=52, key_id=kid, epoch="K").hex())

doc = {"about": "task 228 Python reference, synthetic data (gen_proto_228.py)",
       "constants": constants, "admit_values": admit_values, "admit_accepted": admit_accepted,
       "limiter": limiter, "peek": peek, "route": route,
       "envelope": envelope, "gate": gate, "error": error}
with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    json.dump(doc, f, indent=1)
    f.write("\n")
print("limiter", len(limiter), "peek", len(peek), "route", len(route), "envelope", len(envelope),
      "gate", len(gate), "error", len(error))
