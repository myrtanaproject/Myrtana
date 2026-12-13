"""Generator of py_msg_240.json (task 240 of the Rust port): the Python reference of the node messages: the
receiving of RES_BUNDLE / ACK_BUNDLE / ERR_* replies and the send queue with its repeats (core_entry.py
_reply_in_node / _req_reply_in_node / Outgoing / _tick_in_node, outbox.py, node_layer.py), the liveness of the
node Tor process, the tofu commands during the Tor start, the pinning of the IK seed.

Run (from any directory outside crypto\\v2):
  set MYRTANA_TOR_PATH=C:\\...\\tor.exe
  python -B -I gen_msg_240.py <crypto\\v2 directory> <output>
with PYTHONDONTWRITEBYTECODE=1. The modules of crypto\\v2 (and the fakes of test_b2_n2) are imported unchanged;
nothing is written next to them. Without MYRTANA_TOR_PATH the script stops (the "real_tor" record needs a
real Tor). Fake Tor / fake SOCKS / fake sender (as test_b2_n2) for everything else; the recipient (Bob) is the
real ProtocolA of Python.

Synthetic data only: the seeds are bytes(range(..)) (as the Python tests); keys, addresses, message ids and
packets are NEVER written as values, only decisions, codes, flags and counters. The real-Tor record uses a
random node seed and holds only flags. Time is injected (state.clock), no sleeps in the results.
Determinism: the output is the same bytes on every run.

Format: as py_node_239.json: a JSON array of flat objects, one field per line, fields always in FIELDS order
(id, kind, a..h). Every value of a..h is null or a string of lowercase hex of the UTF-8 bytes of a text
(numbers and flags are decimal texts, "1"/"0" for booleans; lists joined by "," ; groups joined by "|").
id and kind are plain ASCII. Records, by `kind`:

  recv       a=scenario, b=outcome code of the node reply handler (SENT / NETWORK_FAILURE / RESEND / SKIP /
             QUEUED_TERMINAL / QUEUED_NO_KEYS / "accepted" / "rejected"), c=decisions "action/reason" of the
             protocol check (joined by ","), d=outbound status | pool, e=queue counts "waiting:expired",
             f..h = details (counters, flags)
  queue      a=scenario, b=main result, c..h = details (send counters, attempts / next repeat offsets, windows)
  tor_alive  a=scenario, b="1"/"0" (the process is considered alive), c..h = details
  lock       a=scenario, b="1"/"0" (the command was not blocked), c..h = details
  seed       a=scenario, b=call sequence of memlock, c..h = details
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import unittest
from unittest import mock

V2 = sys.argv[1]
OUT = sys.argv[2]
sys.path.insert(0, V2)

if not os.environ.get("MYRTANA_TOR_PATH", "").strip():
    sys.exit("MYRTANA_TOR_PATH is not set: the reference needs a real Tor")

import test_b2_n2 as T2  # noqa: E402  (the fakes and the Base of the Python tests; imports test_fastsync)
import core_entry  # noqa: E402
import core_ipc  # noqa: E402
import ed25519_lib  # noqa: E402
import local_ipc  # noqa: E402
import memlock  # noqa: E402
import onion_transport  # noqa: E402
import outbox  # noqa: E402
import protocol_a  # noqa: E402
import storage  # noqa: E402
import wire  # noqa: E402

FIELDS = ["id", "kind", "a", "b", "c", "d", "e", "f", "g", "h"]
records = []
counts = {}


def hx(v):
    if v is None:
        return None
    if isinstance(v, bool):
        v = "1" if v else "0"
    if isinstance(v, (int, float)):
        v = str(v)
    if isinstance(v, str):
        v = v.encode("utf-8")
    return bytes(v).hex()


def rec(kind, *vals):
    n = counts.get(kind, 0)
    counts[kind] = n + 1
    r = {"id": "%s_%03d" % (kind, n), "kind": kind}
    for f, v in zip(FIELDS[2:], vals):
        r[f] = hx(v)
    for f in FIELDS[2 + len(vals):]:
        r[f] = None
    records.append(r)


def b(x):
    return "1" if x else "0"


IK_A, IK_B, IK_C, IK_X = T2.IK_A, T2.IK_B, T2.IK_C, T2.IK_X
SEED_B = T2.SEED_B
SEED_C = bytes(range(100, 132))
T = T2.T

# ------------------------------------------------------------------ the spy of the protocol decisions
DEC = []


def _spy(name):
    orig = getattr(protocol_a.ProtocolA, name)

    def wrapper(self, *a, **kw):
        d = orig(self, *a, **kw)
        DEC.append("%s/%s" % (d.action.name, d.reason.name))
        return d
    wrapper.__name__ = name
    setattr(protocol_a.ProtocolA, name, wrapper)


for _n in ("check_ack_bundle", "check_error", "accept_res_bundle"):
    _spy(_n)


def take_dec():
    s = ",".join(DEC)
    del DEC[:]
    return s or "-"


# ------------------------------------------------------------------ the harness (Base of test_b2_n2)
class H(T2.Base):
    def runTest(self):  # pragma: no cover
        pass


def fresh(pool=True, old_row=False, prekeys=True):
    H.BOB_PREKEYS = prekeys
    h = H()
    h.setUp()
    h.open_ok(pool=pool, old_row=old_row)
    return h


def finish(h):
    h.doCleanups()


def settle(h, contact=T2.IK_B):
    out = h.state.outgoing
    assert h.wait_for(lambda: contact not in out.running
                      and not any(t.name == "send-req" and t.is_alive() for t in threading.enumerate()))


def node_call(h, fn, *args):
    return h.state.node.run(fn, *args)


def wstatus(h, mid):
    r = node_call(h, lambda _s: h.state.outgoing.protocol.get_outbound(mid))
    return "-" if r is None else r.status


def cnt(h, contact=IK_B):
    c = h.counts(contact)
    return "%d:%d" % (c["WAITING_KEYS"], c["EXPIRED"])


def reply_in(h, mid, reply, now=T, contact=IK_B):
    out = h.state.outgoing
    return node_call(h, core_entry._reply_in_node, out, contact, mid, reply, now)


def req_in(h, reply, now=T, contact=IK_B):
    out = h.state.outgoing
    return node_call(h, core_entry._req_reply_in_node, out, contact, reply, now)


def queued_message(h, mode="none", text="hello"):
    """One message into the queue, the network answers `mode` (none: no reply). Returns (msg_id, envelope)."""
    h.mode = mode
    h.send(text=text)
    settle(h)
    (mid,) = h.msg_ids()
    return mid, h.sent[0][2]


def make_err(ptype, envelope, signer_seed=SEED_B, signer_ik=IK_B, addressee=IK_A, msg_id=None):
    env = wire.parse_envelope(envelope)
    mid = env.msg_id if msg_id is None else msg_id
    if ptype == wire.T_ERR_KEY_LOST:
        ref = {"msg_id": mid, "epoch_id": env.epoch_id, "key_id": env.key_id if env.key_id is not None else 0}
    elif ptype == wire.T_ERR_EPOCH_EXCEEDED:
        ref = {"msg_id": mid, "epoch_id": env.epoch_id, "msg_index": 51}
    else:
        ref = {"msg_id": mid}
    sig = ed25519_lib.sign(signer_seed, wire.signed_error(ptype, None, None, signer_ik, addressee, ref))
    return wire.build_error(ptype, signer_ik, ref, sig)


def flip_last(data):
    return bytes(data[:-1]) + bytes([data[-1] ^ 1])


ATTEMPT = lambda h, mid: "%d" % h.state.outgoing.attempts.get(mid, 0)  # noqa: E731

# ================================================================== recv: ACK_BUNDLE
ERRS = {"KEY_LOST": wire.T_ERR_KEY_LOST, "EPOCH_EXCEEDED": wire.T_ERR_EPOCH_EXCEEDED,
        "EXPIRED": wire.T_ERR_EXPIRED}


def ack_case(name, tamper=None, repeat=False):
    h = fresh()
    mid, env = queued_message(h)
    ack = h.bob.receive(env).ack
    take_dec()
    reply = ack if tamper is None else tamper(ack, mid)
    code = reply_in(h, mid, reply)
    dec = take_dec()
    extra = "-"
    if repeat:
        code2 = reply_in(h, mid, reply)
        extra = "%s/%s" % (code2, take_dec())
    out = h.state.outgoing
    rec("recv", "ack:" + name, code, dec, wstatus(h, mid), cnt(h),
        "%s,%d" % (ATTEMPT(h, mid), out.retry.consecutive_errors(IK_B)), extra,
        b(core_entry._delivery_of(h.state).delivered(IK_B) if core_entry._delivery_of(h.state) else 0),
        b(mid in out.skipped))
    finish(h)


ack_case("valid")
ack_case("valid_then_repeat", repeat=True)
ack_case("bad_signature", lambda a, m: flip_last(a))
ack_case("signer_mismatch", lambda a, m: a[:2] + IK_C + a[34:])
ack_case("unknown_msg_id", lambda a, m: a[:34] + b"\x07" * 16 + a[50:])
ack_case("truncated", lambda a, m: a[:-1])
ack_case("extended", lambda a, m: a + b"\x00")
ack_case("empty", lambda a, m: b"")
ack_case("wrong_type", lambda a, m: a[:1] + bytes([wire.T_RES_BUNDLE]) + a[2:])
ack_case("reserved_flags", lambda a, m: a[:51] + b"\x04" + a[52:])


def ack_other():
    """a valid ack of message 1 handed in as the reply of another message id: no delivery of the other one."""
    h = fresh()
    mid, env = queued_message(h)
    ack = h.bob.receive(env).ack
    take_dec()
    code = reply_in(h, b"\x09" * 16, ack)
    dec = take_dec()
    rec("recv", "ack:valid_for_other_msg_id", code, dec, wstatus(h, mid), cnt(h), ATTEMPT(h, mid))
    finish(h)


ack_other()

# ================================================================== recv: ERR_* (0x12 0x13 0x14)
for nm, pt in ERRS.items():
    def err_case(label, build, nm=nm, pt=pt):
        h = fresh()
        mid, env = queued_message(h)
        take_dec()
        old_env = h.state.outgoing.envelopes.get(mid)
        reply = build(pt, env)
        code = reply_in(h, mid, reply)
        dec = take_dec()
        out = h.state.outgoing
        new_env = out.envelopes.get(mid)
        rec("recv", "err_%s:%s" % (nm.lower(), label), code, dec, wstatus(h, mid), cnt(h),
            "%s,%d" % (ATTEMPT(h, mid), out.retry.consecutive_errors(IK_B)),
            "%s,%s" % (b(mid in out.skipped), b(new_env is not None and new_env != old_env)),
            "%s,%s" % (b(out.retry.is_frozen(IK_B)), b(IK_B in out.needs_keys)),
            b(len(h.sent)))
        finish(h)

    err_case("valid", lambda pt, env: make_err(pt, env))
    err_case("bad_signature", lambda pt, env: flip_last(make_err(pt, env)))
    err_case("signed_by_other_key", lambda pt, env: make_err(pt, env, signer_seed=SEED_C))
    err_case("signer_mismatch", lambda pt, env: make_err(pt, env, signer_seed=SEED_C, signer_ik=IK_C))
    err_case("wrong_addressee", lambda pt, env: make_err(pt, env, addressee=IK_X))
    err_case("unknown_msg_id", lambda pt, env: make_err(pt, env, msg_id=b"\x07" * 16))
    err_case("truncated", lambda pt, env: make_err(pt, env)[:-1])
    err_case("garbage_type", lambda pt, env: b"\x01\x7f" + b"\x00" * 40)


# the circuit breaker through the reply handler: repeated ERR_KEY_LOST of one message
h = fresh()
mid, env = queued_message(h)
take_dec()
err = make_err(wire.T_ERR_KEY_LOST, env)
seq = []
for i in range(4):
    seq.append(reply_in(h, mid, err))
rec("recv", "err_key_lost:repeated_codes", ",".join(seq), take_dec(), wstatus(h, mid), cnt(h),
    "%d" % h.state.outgoing.retry.consecutive_errors(IK_B),
    "%s,%s" % (b(h.state.outgoing.retry.is_frozen(IK_B)), b(mid in h.state.outgoing.skipped)))
finish(h)

# ERR_EXPIRED closes the record and the message is no longer sent automatically
h = fresh()
mid, env = queued_message(h)
take_dec()
code = reply_in(h, mid, make_err(wire.T_ERR_EXPIRED, env))
dec = take_dec()
h.mode = "ack"
h.t += 10 ** 9
core_entry._queue_tick(h.state)
settle(h)
rec("recv", "err_expired:then_timer_does_not_resend", code, dec, wstatus(h, mid), cnt(h), b(len(h.sent)),
    b(mid in h.state.outgoing.skipped))
finish(h)

# ================================================================== recv: REQ_BUNDLE replies
def req_case(name, build=None, repeat=False, err=None):
    h = fresh(pool=False, prekeys=False)
    h.send()                         # QUEUED_NO_KEYS
    h.mode = "none"
    h.tick()                         # one REQ_BUNDLE
    req = h.sent[0][2]
    ok = h.sent[0][2][1] == wire.T_REQ_BUNDLE
    nonce = wire.parse_req_bundle(req).nonce_a
    take_dec()
    if err is not None:
        sig_ik_r, ptype, signer = err
        ref = {"nonce_a": nonce, "retry_after_s": 600} if ptype == wire.T_ERR_RATE_LIMITED else {"nonce_a": nonce}
        sig = ed25519_lib.sign(signer[0], wire.signed_error(ptype, sig_ik_r, signer[1], None, None, ref))
        reply = wire.build_error(ptype, signer[1], ref, sig)
    else:
        h2 = h.bob.issue(req, T)
        reply = h2 if build is None else build(h2)
    res = req_in(h, reply)
    dec = take_dec()
    extra = "-"
    if repeat:
        extra = "%s/%s" % (b(req_in(h, reply)), take_dec())
    out = h.state.outgoing
    pool = node_call(h, lambda s: "%d,%d" % (s.alice_count(IK_B, "AVAILABLE"), s.alice_count(IK_B, "DEPRECATED")))
    pend = node_call(h, lambda _s: out.protocol.get_request(nonce) is not None)
    rec("recv", "req:" + name, "accepted" if res else "rejected", dec, pool, cnt(h),
        "%s,%s" % (b(ok), b(pend)), extra,
        "%s,%s" % (b(IK_B in out.req_started), b(IK_B in out.needs_keys)),
        "%d" % out.retry.req_bundle_retries(IK_B))
    finish(h)


req_case("res_valid")
req_case("res_valid_replayed", repeat=True)
req_case("res_bad_signature", lambda r: flip_last(r))
req_case("res_signer_mismatch", lambda r: r[:2] + IK_C + r[34:])
req_case("res_wrong_nonce", lambda r: r[:34] + b"\x05" * 32 + r[66:])
req_case("res_truncated", lambda r: r[:-1])
req_case("res_wrong_type", lambda r: r[:1] + bytes([wire.T_ACK_BUNDLE]) + r[2:])
req_case("res_reserved_flags", lambda r: r[:66] + b"\x80" + r[67:])
req_case("res_empty", lambda r: b"")
for nm, pt in (("rate_limited", wire.T_ERR_RATE_LIMITED), ("stale_request", wire.T_ERR_STALE_REQUEST)):
    req_case("err_%s_valid" % nm, err=(IK_A, pt, (SEED_B, IK_B)))
    req_case("err_%s_bad_signature_other_key" % nm, err=(IK_A, pt, (SEED_C, IK_B)))
    req_case("err_%s_signer_mismatch" % nm, err=(IK_A, pt, (SEED_C, IK_C)))
    req_case("err_%s_wrong_addressee" % nm, err=(IK_X, pt, (SEED_B, IK_B)))

# ================================================================== queue
for name, v in (("ENVELOPE_RETRY_INTERVALS_S", ",".join(str(x) for x in core_entry.ENVELOPE_RETRY_INTERVALS_S)),
                ("ENVELOPE_MAX_ATTEMPTS", core_entry.ENVELOPE_MAX_ATTEMPTS),
                ("QUEUE_DRAIN_INTERVAL_S", core_entry.QUEUE_DRAIN_INTERVAL_S),
                ("SEND_WAIT_S", core_entry.SEND_WAIT_S),
                ("SEND_SENDER_TIMEOUT_S", core_entry.SEND_SENDER_TIMEOUT_S),
                ("SEND_MAX_TEXT_BYTES", core_entry.SEND_MAX_TEXT_BYTES),
                ("BACKOFF_MINUTES", ",".join(str(x) for x in outbox.BACKOFF_MINUTES)),
                ("BACKOFF_CAP_MINUTES", outbox.BACKOFF_CAP_MINUTES),
                ("MAX_CONTACT_ERRORS", outbox.MAX_CONTACT_ERRORS),
                ("MAX_RESET_ATTEMPTS", outbox.MAX_RESET_ATTEMPTS),
                ("MAX_RETRIES", outbox.MAX_RETRIES),
                ("MAX_REQ_BUNDLE_RETRIES", outbox.MAX_REQ_BUNDLE_RETRIES),
                ("QUEUE_DAYS_S", outbox.QUEUE_DAYS_S),
                ("QUEUE_DAYS_MS", outbox.QUEUE_DAYS_MS),
                ("PUBLISH_RETRY_MS", core_entry.PUBLISH_RETRY_MS),
                ("SOCKS_RETRY_MS", core_entry.SOCKS_RETRY_MS),
                ("SOCKS_LISTENER_PARAMS", "%d,%d,%d,%d,%d" % (
                    core_entry.LISTENER_MAX_CONNECTIONS, core_entry.LISTENER_READ_TIMEOUT_S,
                    core_entry.LISTENER_CONN_LIFETIME_S, core_entry.LISTENER_MAX_FRAMES_PER_CONN,
                    core_entry.LISTENER_IDLE_TIMEOUT_S))):
    rec("queue", "const:" + name, v)

# backoff table
rec("queue", "backoff_ms", ",".join(str(outbox.backoff_ms(n)) for n in range(1, 13)))
try:
    outbox.backoff_ms(0)
    bad = "no error"
except ValueError:
    bad = "ValueError"
rec("queue", "backoff_ms_zero", bad)

# send ok: the envelope is sent once, the row is removed after ACK_BUNDLE, the delivery counter
h = fresh()
h.mode = "ack"
r = h.send()
types = ",".join(str(p[1]) for _n, _o, p in h.sent)
rec("queue", "send_ok", r["status"], len(h.sent), types, cnt(h),
    "%d" % core_entry._delivery_of(h.state).delivered(IK_B), "%d" % len(h.state.outgoing.attempts),
    b(h.sent[0][1] == T2.ONION_B), b(h.sent[0][0].startswith("send-")))
finish(h)

# the envelope repeats by the window: exactly 5 attempts, same envelope; the offsets and the boundaries
h = fresh()
h.mode = "fail"
r = h.send()
out = h.state.outgoing
(mid,) = h.msg_ids()
seqs = []
for n, interval in enumerate((10, 30, 120, 300), 1):
    off = out.next_due[mid] - h.t
    sent_before = len(h.sent)
    h.t += interval * 1000 - 1
    h.tick()
    early = len(h.sent) - sent_before
    h.t += 1
    h.tick()
    seqs.append("%d:%d:%d:%d" % (n, off, early, len(h.sent) - sent_before))
rec("queue", "retry_schedule", r["status"], "|".join(seqs), len(h.sent), out.attempts[mid],
    "-" if out.next_due[mid] is None else out.next_due[mid], cnt(h),
    b(len({p for _n, _o, p in h.sent}) == 1), b(out.due(mid, h.t + 900_000)))
h.t += 900_000
h.tick()
n5 = len(h.sent)
h.t += 10 ** 8
h.tick()
rec("queue", "retry_exhausted_stays", n5, len(h.sent), cnt(h), out.attempts[mid], b(mid in h.msg_ids()))
# "Tor is available again": a new series, delivered with the same envelope
h.mode = "ack"
core_entry._on_tor_back(h.state)
ok = h.wait_for(lambda: h.counts() == {"WAITING_KEYS": 0, "EXPIRED": 0})
rec("queue", "tor_back_new_series", b(ok), len(h.sent), len({p for _n, _o, p in h.sent}), len(out.attempts),
    "%d" % core_entry._delivery_of(h.state).delivered(IK_B))
finish(h)

# the timer window: due before / at the moment (no extra attempts, first attempt at once)
h = fresh()
h.mode = "fail"
h.send()
out = h.state.outgoing
(mid,) = h.msg_ids()
rec("queue", "due_window", b(out.due(mid, h.t + 9_999)), b(out.due(mid, h.t + 10_000)), len(h.sent),
    b(out.due(b"\x01" * 16, h.t)))
finish(h)

# the strict order of the contact: a failed head holds the following messages
h = fresh()
h.mode = "fail"
h.send(text="first")
h.t += 1                       # the order is by (created_at_ms, msg_id): msg_id is random, so the times differ
h.send(text="second")
settle(h)
first_n = len(h.sent)
queue_order = h.msg_ids()
h.mode = "ack"
h.t += 10_000
h.tick()
h.wait_for(lambda: h.counts() == {"WAITING_KEYS": 0, "EXPIRED": 0})
got = [wire.parse_envelope(p).msg_id for _n, _o, p in h.sent if p[1] == wire.T_DATA_ENVELOPE]
distinct = []
for g in got:
    if g not in distinct:
        distinct.append(g)
rec("queue", "strict_order", first_n, len(queue_order), b(distinct == queue_order), len(got), cnt(h))
finish(h)

# no keys: QUEUED_NO_KEYS and the automatic REQ_BUNDLE, its repeat window and the limit
h = fresh(pool=False, prekeys=False)
r = h.send()
rec("queue", "no_keys_queued", r["status"], len(h.sent), b(IK_B in h.state.outgoing.needs_keys), cnt(h))
h.mode = "none"
h.tick()
n1 = sum(1 for _n, _o, p in h.sent if p[1] == wire.T_REQ_BUNDLE)
h.tick()
n2 = sum(1 for _n, _o, p in h.sent if p[1] == wire.T_REQ_BUNDLE)
h.t += outbox.backoff_ms(1) - 1
h.tick()
n3 = sum(1 for _n, _o, p in h.sent if p[1] == wire.T_REQ_BUNDLE)
h.t += 1
h.tick()
n4 = sum(1 for _n, _o, p in h.sent if p[1] == wire.T_REQ_BUNDLE)
rec("queue", "req_bundle_window", n1, n2, n3, n4, h.state.outgoing.retry.req_bundle_retries(IK_B))
for _ in range(outbox.MAX_REQ_BUNDLE_RETRIES + 3):
    h.t += outbox.backoff_ms(outbox.MAX_REQ_BUNDLE_RETRIES) + 1
    h.tick()
total = sum(1 for _n, _o, p in h.sent if p[1] == wire.T_REQ_BUNDLE)
rec("queue", "req_bundle_limit", total, h.state.outgoing.retry.req_bundle_retries(IK_B),
    b(h.state.outgoing.retry.req_bundle_due(IK_B, h.t + 10 ** 9)))
finish(h)

# the RetryCounters of REQ_BUNDLE by hand (boundary inclusive)
rc = outbox.RetryCounters()
t0 = 1_000_000
seq = []
nxt = rc.record_req_bundle_sent(IK_B, t0)
seq.append("first:%d" % (nxt - t0))
seq.append("due_before:%s" % b(rc.req_bundle_due(IK_B, nxt - 1)))
seq.append("due_at:%s" % b(rc.req_bundle_due(IK_B, nxt)))
now = nxt
for i in range(outbox.MAX_REQ_BUNDLE_RETRIES + 1):
    r2 = rc.record_req_bundle_sent(IK_B, now)
    seq.append("r%d:%s" % (rc.req_bundle_retries(IK_B), "None" if r2 is None else r2 - now))
    if r2 is None:
        break
    now = r2
rec("queue", "retry_counters_req_bundle", "|".join(seq), rc.req_bundle_retries(IK_B),
    b(rc.req_bundle_due(IK_B, now + 10 ** 12)))
rc.clear_req_bundle(IK_B)
rec("queue", "retry_counters_clear", rc.req_bundle_retries(IK_B), b(rc.req_bundle_due(IK_B, now)))

# the circuit breaker (12.4)
rc = outbox.RetryCounters()
seq = [rc.record_crypto_error(IK_B, wire.T_ERR_KEY_LOST) for _ in range(outbox.MAX_CONTACT_ERRORS)]
fr = rc.is_frozen(IK_B)
rb1 = rc.begin_reset(IK_B)
rb2 = rc.begin_reset(IK_B)
rc.reset_failed(IK_B)
off = not rc.automation_enabled(IK_B)
after_off = rc.record_crypto_error(IK_B, wire.T_ERR_EPOCH_EXCEEDED)
rc.reset_succeeded(IK_B)
rec("queue", "circuit_breaker", ",".join(seq), b(fr), "%s,%s" % (b(rb1), b(rb2)), b(off), after_off,
    "%s,%s,%d" % (b(rc.is_frozen(IK_B)), b(rc.automation_enabled(IK_B)), rc.consecutive_errors(IK_B)))
rc = outbox.RetryCounters()
rc.record_crypto_error(IK_B, wire.T_ERR_KEY_LOST)
rc.record_success(IK_B)
try:
    rc.record_crypto_error(IK_B, wire.T_ERR_EXPIRED)
    bad = "no error"
except ValueError:
    bad = "ValueError"
rec("queue", "counters_misc", rc.consecutive_errors(IK_B), bad,
    "%s,%s,%s" % (rc.record_message_error(b"\x01" * 16), rc.record_message_error(b"\x01" * 16),
                  (rc.forget_message(b"\x01" * 16), rc.record_message_error(b"\x01" * 16))[1]))

# the delivery period (11.5): boundary inclusive, payload nulled, terminal, exit only explicitly
import tempfile  # noqa: E402

tmp = tempfile.mkdtemp(prefix="myrt-gen240-")
ks = storage.KeyStore.create(os.path.join(tmp, "q.db"), "password-synthetic-240", salt=bytes(range(16)),
                             node_seeds=T2.SEEDS)
try:
    sq = outbox.SendQueue(ks)
    sq.enqueue(IK_B, b"\x01" * 16, T, b"old")
    sq.enqueue(IK_B, b"\x02" * 16, T + 5, b"newer")
    try:
        sq.enqueue(IK_B, b"\x01" * 16, T, b"dup")
        dup = "no error"
    except storage.KeyExistsError:
        dup = "KeyExistsError"
    d = outbox.QUEUE_DAYS_MS
    s1 = sq.terminal(IK_B, T + d - 1)
    s2 = sq.terminal(IK_B, T + d)
    st1 = ks.send_queue_get(IK_B, b"\x01" * 16)
    st2 = ks.send_queue_get(IK_B, b"\x02" * 16)
    s3 = sq.terminal(IK_B, T + d + 5)
    rec("queue", "expiry_boundary", "%s,%s,%s" % (b(s1), b(s2), b(s3)), dup,
        "%s,%s" % (st1[0], b(st1[2] is None)), "%s,%s" % (st2[0], b(st2[2] is None)),
        b(sq.can_send(IK_B, T + d + 5)), b(sq.auto_req_bundle_allowed(IK_B, T + d + 5)),
        "%d" % sq.restart_with_new_nonce(IK_B),
        ",".join(s for _m, s, _c in sq.pending(IK_B)))
    for bad_ms in (-1, 1.5, "1"):
        try:
            outbox.queue_expired(0, bad_ms)
            res = "no error"
        except ValueError:
            res = "ValueError"
        rec("queue", "check_ms_%s" % type(bad_ms).__name__ + ("_neg" if bad_ms == -1 else ""), res)
    sent_rows = []
    sq2 = outbox.SendQueue(ks)
    sq2.enqueue(IK_C, b"\x03" * 16, T, b"a")
    sq2.enqueue(IK_C, b"\x04" * 16, T + 1, b"b")
    ids = sq2.on_keys_received(IK_C, T + 2, lambda m, p: sent_rows.append(p))
    rec("queue", "on_keys_received_order", b"".join(sent_rows), len(ids), len(sq2.pending(IK_C)))
finally:
    ks.close()
    shutil.rmtree(tmp, ignore_errors=True)

# an old row (older than the period) at send: QUEUED_TERMINAL, nothing sent, the row is EXPIRED
h = fresh(old_row=True)
h.mode = "ack"
r = h.send(text="new")
rec("queue", "send_in_terminal", r["status"], len(h.sent), cnt(h), b(node_call(h, lambda _s: not h.state.outgoing.queue.can_send(IK_B, T))))
finish(h)

# the node closed: the waiters are completed, the timer is stopped, a repeated close is harmless
h = fresh()
out = h.state.outgoing
h.mode = "fail"
h.send()
with h.env():
    h.h["close_node"]()
rec("queue", "close_stops_timer", b(out.closed), b(out.stop.is_set()), b(h.state.outgoing is None),
    b(len(out.envelopes) == 0))
finish(h)

# ================================================================== tor_alive
class P:
    def __init__(self, v=None, raises=False):
        self.v, self.raises = v, raises

    def poll(self):
        if self.raises:
            raise OSError("x")
        return self.v


h = fresh()
st = h.state
rec("tor_alive", "running_fake", b(core_entry._tor_available(st)), b(st.listener is not None))
for nm, proc in (("poll_none", P(None)), ("poll_exit0", P(0)), ("poll_exit1", P(1)), ("poll_raises", P(raises=True)),
                 ("no_poll", object())):
    st.tor._proc = proc
    rec("tor_alive", "proc:" + nm, b(core_entry._tor_available(st)))
del st.tor._proc
rec("tor_alive", "proc:absent", b(core_entry._tor_available(st)))
lst, st.listener = st.listener, None
rec("tor_alive", "no_listener", b(core_entry._tor_available(st)))
st.listener = lst
tor, st.tor = st.tor, None
rec("tor_alive", "no_tor", b(core_entry._tor_available(st)))
st.tor = tor
# a dead process of the node: send is queued as NETWORK_FAILURE, nothing is sent
st.tor._proc = P(1)
r = h.send()
rec("tor_alive", "dead_process_send", r["status"], len(h.sent), cnt(h), b(core_entry._tor_available(st)))
st.tor._proc = P(None)
rec("tor_alive", "process_back", b(core_entry._tor_available(st)))
# the second (send) process: dead -> restart once per window
h.socks[0]._proc = P(1)
h.socks_fail = True
r1 = h.send()
n1 = len(h.socks)
r2 = h.send()
n2 = len(h.socks)
rec("tor_alive", "socks_dead_restart_window", r1["status"], n1, n2, b(core_entry._socks_available(st)))
finish(h)

# a real child process (not Tor): alive, then terminated
cp = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"],
                      stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
h = fresh()
h.state.tor._proc = cp
a1 = core_entry._tor_available(h.state)
cp.terminate()
cp.wait(10)
a2 = core_entry._tor_available(h.state)
rec("tor_alive", "real_child_process_exit", b(a1), b(a2), b(cp.poll() is not None))
finish(h)

# the real Tor: the node starts, then the process of tor.exe is stopped
real_seeds = (os.urandom(32), os.urandom(32))
H.BOB_PREKEYS = True
h = H()
h.setUp()
h.state.tor_factory = core_entry._default_tor_factory
h.state.socks_factory = None
h.state.sender_factory = core_entry._default_sender_factory
store = storage.KeyStore.create(h.path, T2.PASSWORD, salt=T2.SALT, node_seeds=real_seeds)
store.close()
with h.env():
    rep = h.h["open_node"](password=T2.PASSWORD)
tor = h.state.tor
proc = getattr(tor, "_proc", None)
up = core_entry._tor_available(h.state)
if proc is not None:
    proc.terminate()
    try:
        proc.wait(20)
    except Exception:  # noqa: BLE001
        proc.kill()
        proc.wait(20)
down = core_entry._tor_available(h.state)
rec("tor_alive", "real_tor_exit", b(rep == {}), b(proc is not None), b(up), b(down),
    b(h.state.node_open()), b(h.state.listener is not None), b(proc is not None and proc.poll() is not None))
with h.env():
    h.h["close_node"]()
rec("tor_alive", "real_tor_close", b(h.state.tor is None), b(h.state.node_open()))
finish(h)

# ================================================================== lock: the Tor start does not block tofu_*
def dispatch(h, cmd, **args):
    disp = core_ipc.Dispatcher(h.h)
    data = json.dumps(dict(args, cmd=cmd)).encode("utf-8")
    return json.loads(disp.handle(data, peer=core_ipc.Peer(role=local_ipc.ROLE_WINDOW)).decode("utf-8"))


def lock_case(name, hold_in):
    H.BOB_PREKEYS = True
    h = H()
    h.setUp()
    h.prepare()
    started = threading.Event()
    release = threading.Event()

    class SlowTor:
        def __init__(self, seed):
            self.stopped = 0

        def start(self):
            if hold_in == "start":
                started.set()
                release.wait(20)

        def stop(self):
            self.stopped += 1

        def publish(self, ports=None):
            if hold_in == "publish":
                started.set()
                release.wait(20)
            return "fakeservice"

    h.state.tor_factory = lambda seed: SlowTor(seed)
    res = {}

    def do_open():
        with mock.patch.dict(os.environ, {"MYRTANA_STORE_PATH": h.path}):
            res["open"] = dispatch(h, "open_node", password=T2.PASSWORD)

    th = threading.Thread(target=do_open)
    th.start()
    assert started.wait(10)
    outs = {}

    def run(label, **kw):
        cmd = kw.pop("cmd")
        outs[label] = dispatch(h, cmd, **kw)

    ths = []
    for label, kw in (("pending", {"cmd": "tofu_pending"}),
                      ("answer", {"cmd": "tofu_answer", "id": "0" * 16, "accept": False})):
        t = threading.Thread(target=run, args=(label,), kwargs=kw)
        t.start()
        ths.append(t)
    for t in ths:
        t.join(5)
    free = [not t.is_alive() for t in ths]
    open_still = th.is_alive()
    release.set()
    th.join(20)
    for t in ths:
        t.join(5)
    code = lambda d: "ok" if d.get("ok") is True else d.get("code")  # noqa: E731
    rec("lock", name, b(all(free)), "%s,%s" % (b(free[0]), b(free[1])), b(open_still),
        "%s,%s" % (code(outs.get("pending", {})), code(outs.get("answer", {}))),
        code(res.get("open", {})), b(h.state.node_open()), b(h.state.listener is not None))
    finish(h)


lock_case("tofu_during_tor_start", "start")
lock_case("tofu_during_publish", "publish")

# ================================================================== seed: the IK seed pinning
CALLS = []
_orig_lock, _orig_unlock = memlock.lock, memlock.unlock


def _lk(buf):
    CALLS.append(("lock", sys._getframe(1).f_code.co_name, len(buf), type(buf).__name__))
    return _orig_lock(buf)


def _ul(buf):
    CALLS.append(("unlock", sys._getframe(1).f_code.co_name, len(buf), type(buf).__name__))
    return _orig_unlock(buf)


def fmt(calls):
    return ",".join("%s:%s:%d:%s" % c for c in calls) or "-"


memlock.lock, memlock.unlock = _lk, _ul
try:
    H.BOB_PREKEYS = True
    h = H()
    h.setUp()
    h.prepare()
    del CALLS[:]
    with h.env():
        rep = h.h["open_node"](password=T2.PASSWORD)
    c_open = list(CALLS)
    del CALLS[:]
    with h.env():
        h.h["close_node"]()
    c_close = list(CALLS)
    n_seed_lock = sum(1 for c in c_open if c[0] == "lock" and c[1] == "_take_onion_seed")
    rec("seed", "open_close", fmt(c_open), fmt(c_close), b(rep == {}),
        "%d" % n_seed_lock, "%d" % sum(1 for c in c_close if c[0] == "unlock"),
        b(all(c[3] == "bytearray" for c in c_open + c_close)),
        "%d" % len([c for c in c_open if c[0] == "lock"]),
        "%d" % len([c for c in c_close if c[0] == "unlock"]))
    del CALLS[:]
    with h.env():
        h.h["open_node"](password=T2.PASSWORD)
        h.h["close_node"]()
    rec("seed", "reopen", fmt(CALLS))
    del CALLS[:]
    with h.env():
        try:
            h.h["open_node"](password="wrong-synthetic-240-xx")
            res = "ok"
        except core_ipc.CoreError as e:
            res = e.code
    rec("seed", "wrong_password", fmt(CALLS), res)
    finish(h)
finally:
    memlock.lock, memlock.unlock = _orig_lock, _orig_unlock

# ================================================================== write
lines = ["["]
for i, rr in enumerate(records):
    lines.append("  {")
    for j, f in enumerate(FIELDS):
        v = rr[f]
        lines.append('    %s: %s%s' % (json.dumps(f), "null" if v is None else json.dumps(v),
                                       "," if j < len(FIELDS) - 1 else ""))
    lines.append("  }" + ("," if i < len(records) - 1 else ""))
lines.append("]")
with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
    fh.write("\n".join(lines) + "\n")
print("records:", len(records), dict(sorted(counts.items())))
