"""Task 226 (step 5.5 part 1): the Python reference for the Rust tests of the outgoing queue
logic (myrtana_proto::outbox).

Usage:  python -B -I gen_proto_226.py <dir-with-crypto-v2> <output.json>

<dir-with-crypto-v2> is the format 2 Python tree (outbox.py, storage.py, wire.py, ...). Synthetic
data only. A scenario is a list of operations ("ops"); the script executes them on the real
outbox.py (functions, RetryCounters, SendQueue over a real KeyStore in a temporary directory) and
writes the result of every operation as a string ("res"). The Rust test replays the same ops
and compares the strings.

Result strings:  ok (no value) | b:0/b:1 | i:<int> | none | s:<code> | err:<exception text> |
  p:<msg_id>,<status>,<created>;... (pending) |
  l:<msg_id>,... (on_keys_received: the sent list) followed by "|c:<msg_id>=<payload>,..."
  (the calls of send, in order); a failure of send: "send_err|c:...".
Only pending (msg_id, status, created), the returns of terminal / restart and the list of calls
are compared: ver and the blob are not.
"""
import hashlib
import json
import sys
import tempfile
import os

V2, OUT = sys.argv[1], sys.argv[2]
sys.path.insert(0, V2)
import test_fastsync  # noqa: F401,E402
import outbox  # noqa: E402
import storage  # noqa: E402

PASSWORD = "proto226-synthetic-password-xyz"
SALT = bytes(range(16))
I64_MAX = 2 ** 63 - 1
I64_MIN = -2 ** 63
D = outbox.QUEUE_DAYS_MS


def sha(s):
    return hashlib.sha256(s.encode()).digest()


def cid(n):
    return sha("proto226-contact-" + n).hex()


def mid(n):
    return sha("proto226-msg-" + str(n))[:16].hex()


def mid_raw(b):
    """A 16-byte id with a chosen first byte (to order by msg_id)."""
    return (bytes([b]) + bytes(15)).hex()


A, B, C = cid("A"), cid("B"), cid("C")
BAD_CONTACTS = ["", "00", bytes(31).hex(), bytes(33).hex(), bytes(64).hex()]
BAD_MSGS = ["", "00", bytes(15).hex(), bytes(17).hex(), bytes(32).hex()]
NEG = [-1, -2, -1000, I64_MIN]
HUGE = [0, 1, I64_MAX]


class Runner:
    def __init__(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = storage.KeyStore.create(os.path.join(self.tmp.name, "k.sqlite"), PASSWORD, salt=SALT)
        self.rc = outbox.RetryCounters()
        self.sq = outbox.SendQueue(self.store)

    def close(self):
        self.store.close()
        self.tmp.cleanup()

    def run(self, op):
        try:
            return self._run(op)
        except (ValueError, storage.KeyExistsError) as e:
            return "err:" + str(e)

    @staticmethod
    def _b(x):
        return "b:1" if x else "b:0"

    def _run(self, op):
        name, a = op[0], op[1:]
        h = bytes.fromhex
        if name == "backoff":
            return "i:%d" % outbox.backoff_ms(a[0])
        if name == "deadline":
            return "i:%d" % outbox.queue_deadline_ms(a[0])
        if name == "expired":
            return self._b(outbox.queue_expired(a[0], a[1]))
        if name == "check_ms":
            outbox._check_ms(a[0], "created_at_ms" if a[1] == "created" else "now_ms")
            return "ok"
        if name == "check_contact":
            outbox._check_contact(h(a[0]))
            return "ok"
        if name == "check_msg":
            outbox._check_msg_id(h(a[0]))
            return "ok"
        if name == "rc_new":
            self.rc = outbox.RetryCounters()
            return "ok"
        if name == "rc_clear":
            self.rc.clear()
            return "ok"
        if name == "crypto":
            return "s:" + self.rc.record_crypto_error(h(a[0]), a[1])
        if name == "success":
            self.rc.record_success(h(a[0]))
            return "ok"
        if name == "begin_reset":
            return self._b(self.rc.begin_reset(h(a[0])))
        if name == "reset_failed":
            self.rc.reset_failed(h(a[0]))
            return "ok"
        if name == "reset_succeeded":
            self.rc.reset_succeeded(h(a[0]))
            return "ok"
        if name == "is_frozen":
            return self._b(self.rc.is_frozen(h(a[0])))
        if name == "automation":
            return self._b(self.rc.automation_enabled(h(a[0])))
        if name == "errors":
            return "i:%d" % self.rc.consecutive_errors(h(a[0]))
        if name == "msg_error":
            return "s:" + self.rc.record_message_error(h(a[0]))
        if name == "forget":
            self.rc.forget_message(h(a[0]))
            return "ok"
        if name == "req_sent":
            r = self.rc.record_req_bundle_sent(h(a[0]), a[1])
            return "none" if r is None else "i:%d" % r
        if name == "req_due":
            return self._b(self.rc.req_bundle_due(h(a[0]), a[1]))
        if name == "req_retries":
            return "i:%d" % self.rc.req_bundle_retries(h(a[0]))
        if name == "req_clear":
            self.rc.clear_req_bundle(h(a[0]))
            return "ok"
        if name == "sq_new":
            self.store.close()
            self.tmp.cleanup()
            self.tmp = tempfile.TemporaryDirectory()
            self.store = storage.KeyStore.create(os.path.join(self.tmp.name, "k.sqlite"), PASSWORD, salt=SALT)
            self.sq = outbox.SendQueue(self.store)
            return "ok"
        if name == "enqueue":
            self.sq.enqueue(h(a[0]), h(a[1]), a[2], h(a[3]))
            return "ok"
        if name == "terminal":
            return self._b(self.sq.terminal(h(a[0]), a[1]))
        if name == "can_send":
            return self._b(self.sq.can_send(h(a[0]), a[1]))
        if name == "auto":
            return self._b(self.sq.auto_req_bundle_allowed(h(a[0]), a[1]))
        if name == "restart":
            return "i:%d" % self.sq.restart_with_new_nonce(h(a[0]))
        if name == "pending":
            rows = self.sq.pending(h(a[0]))
            return "p:" + ";".join("%s,%s,%d" % (m.hex(), s, c) for m, s, c in rows)
        if name == "on_keys":
            calls = []
            fail_at = a[2]

            def send(m, payload):
                calls.append("%s=%s" % (m.hex(), bytes(payload).hex()))
                if fail_at is not None and len(calls) - 1 == fail_at:
                    raise RuntimeError("send failed")

            try:
                sent = self.sq.on_keys_received(h(a[0]), a[1], send)
                head = "l:" + ",".join(m.hex() for m in sent)
            except RuntimeError:
                head = "send_err"
            except ValueError as e:
                head = "err:" + str(e)
            return head + "|c:" + ",".join(calls)
        raise AssertionError(name)


scenarios = []


def scenario(name, ops):
    r = Runner()
    try:
        res = [r.run(op) for op in ops]
    finally:
        r.close()
    scenarios.append({"name": name, "ops": ops, "res": res})


# 1. backoff_ms: 1..12, the ceiling, the limits, the refusals
scenario("backoff", [["backoff", n] for n in [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 100, 1000, I64_MAX]]
         + [["backoff", n] for n in [0, -1, -5, I64_MIN]])

# 2. queue_deadline_ms / queue_expired: the boundary, the order of the checks
ops = [["deadline", c] for c in [0, 1, 1_794_700_000_000, I64_MAX] + NEG]
for created in (0, 1000, 1_794_700_000_000):
    for now in (created + D - 1, created + D, created + D + 1, 0, created):
        ops.append(["expired", created, now])
ops += [["expired", I64_MAX, I64_MAX], ["expired", 0, I64_MAX], ["expired", 5, I64_MIN]]
# several wrong arguments: now first, then created_at
ops += [["expired", -1, -1], ["expired", -1, 5], ["expired", 5, -1], ["expired", I64_MIN, I64_MIN]]
scenario("deadline_expired", ops)

# 3. the argument checks
ops = [["check_ms", v, k] for v in [0, 1, I64_MAX, -1, I64_MIN] for k in ("created", "now")]
ops += [["check_contact", x] for x in [bytes(32).hex(), (bytes([7]) * 32).hex()] + BAD_CONTACTS]
ops += [["check_msg", x] for x in [bytes(16).hex(), (bytes([9]) * 16).hex()] + BAD_MSGS]
scenario("checks", ops)

# 4. the circuit breaker (12.4)
ops = [["rc_new"]]
ops += [["errors", A], ["is_frozen", A], ["automation", A], ["req_retries", A]]  # an unknown contact
ops += [["crypto", A, 0x13], ["errors", A], ["crypto", A, 0x12], ["errors", A], ["is_frozen", A],
        ["crypto", A, 0x13], ["errors", A], ["is_frozen", A], ["automation", A],
        ["crypto", A, 0x12], ["errors", A], ["is_frozen", A]]            # still CONTACT_FROZEN
ops += [["success", A], ["errors", A], ["is_frozen", A]]                 # the freezing stays
ops += [["begin_reset", A], ["begin_reset", A], ["automation", A],
        ["reset_failed", A], ["automation", A], ["crypto", A, 0x13], ["errors", A], ["begin_reset", A],
        ["is_frozen", A]]
ops += [["crypto", B, 0x12], ["errors", B], ["automation", B]]           # another contact is independent
ops += [["reset_succeeded", A], ["is_frozen", A], ["errors", A], ["automation", A], ["begin_reset", A],
        ["reset_failed", A], ["automation", A], ["reset_failed", C], ["automation", C]]
# reset_failed before any attempt: the automation stays on
ops += [["rc_new"], ["reset_failed", A], ["automation", A], ["begin_reset", A], ["reset_failed", A],
        ["automation", A], ["reset_succeeded", A], ["automation", A]]
# a mixed series to the freezing, then the clear
ops += [["rc_new"], ["crypto", A, 0x13], ["crypto", A, 0x12], ["crypto", A, 0x13], ["is_frozen", A],
        ["rc_clear"], ["is_frozen", A], ["errors", A], ["automation", A]]
scenario("circuit_breaker", ops)

# 5. err_type 0..255 on a fresh contact
ops = []
for t in range(256):
    ops += [["rc_new"], ["crypto", A, t], ["errors", A]]
scenario("err_type_all", ops)

# 6. the order of the checks of record_crypto_error and the refusals of every method
ops = [["rc_new"]]
ops += [["crypto", x, t] for x in BAD_CONTACTS for t in (0, 1, 0x12, 0x13, 255)]
ops += [["crypto", A, t] for t in (0, 0x11, 0x14, 255)]
for m in ("success", "begin_reset", "reset_failed", "reset_succeeded", "is_frozen", "automation", "errors",
          "req_retries", "req_clear"):
    ops += [[m, x] for x in BAD_CONTACTS]
for m in ("req_sent", "req_due"):
    ops += [[m, x, 1000] for x in BAD_CONTACTS]
    ops += [[m, x, n] for x in [A] + BAD_CONTACTS for n in NEG]          # now first, then the contact
ops += [["errors", A], ["req_retries", A], ["is_frozen", A]]               # nothing changed
scenario("counters_refusals", ops)

# 7. the repeat of a message (12.4)
M1, M2 = mid(1), mid(2)
ops = [["rc_new"], ["msg_error", M1], ["msg_error", M1], ["msg_error", M1], ["msg_error", M2],
       ["forget", M1], ["msg_error", M1], ["msg_error", M1], ["forget", M2], ["forget", M2],
       ["msg_error", M2], ["rc_clear"], ["msg_error", M1], ["msg_error", M1]]
ops += [["msg_error", x] for x in BAD_MSGS] + [["forget", x] for x in BAD_MSGS]
scenario("message_errors", ops)

# 8. the repeats of REQ_BUNDLE (12.2): 12 sendings, due before / at the next moment
T0 = 1_794_700_000_000
ops = [["rc_new"], ["req_due", A, T0], ["req_retries", A]]
# the schedule of the moments is not known to the generator in advance; it is replayed on the real class
probe = outbox.RetryCounters()
cur = T0
for i in range(12):
    nxt = probe.record_req_bundle_sent(bytes.fromhex(A), cur)
    ops += [["req_sent", A, cur], ["req_retries", A]]
    if nxt is not None:
        ops += [["req_due", A, nxt - 1], ["req_due", A, nxt], ["req_due", A, nxt + 1]]
        cur = nxt
    else:
        ops += [["req_due", A, cur], ["req_due", A, cur + 10 ** 12]]
        cur += 1000
ops += [["req_clear", A], ["req_retries", A], ["req_due", A, cur + 10 ** 12], ["req_sent", A, cur],
        ["req_retries", A]]
# a sending at the same moment twice; the contact B untouched; the huge moments
ops += [["req_sent", B, 0], ["req_sent", B, 0], ["req_sent", B, 0], ["req_retries", B],
        ["req_due", B, 0], ["req_due", B, 60_000], ["req_due", B, 360_000], ["req_due", B, 360_000 + 5 * 60_000]]
ops += [["req_sent", C, I64_MAX], ["req_due", C, I64_MAX], ["req_retries", C]]
ops += [["req_sent", cid("D"), I64_MAX], ["req_sent", cid("D"), I64_MAX], ["req_retries", cid("D")],
        ["req_due", cid("D"), I64_MAX]]
# clear_req_bundle of an unknown contact is a no-op
ops += [["req_clear", cid("Z")], ["req_retries", cid("Z")]]
# the freezing and the repeats are independent
ops += [["crypto", A, 0x13], ["req_retries", A], ["rc_clear"], ["req_due", A, cur + 10 ** 12],
        ["req_retries", A]]
scenario("req_bundle_repeats", ops)

# 9. the queue: enqueue, the order, the duplicates, the order of the checks
P1, P2, P3 = b"payload-one".hex(), b"".hex(), bytes(range(200)).hex()
m_lo, m_mid, m_hi = mid_raw(1), mid_raw(2), mid_raw(3)
ops = [["sq_new"], ["pending", A], ["enqueue", A, m_hi, 100, P1], ["enqueue", A, m_lo, 100, P2],
       ["enqueue", A, m_mid, 50, P3], ["enqueue", A, m_mid, 999, P1],       # a repeat of the pair
       ["enqueue", A, m_mid, 50, P1], ["enqueue", B, m_mid, 70, P1],          # another contact: allowed
       ["enqueue", A, mid(9), 0, P1], ["enqueue", A, mid(8), I64_MAX, P2],
       ["pending", A], ["pending", B], ["pending", C]]
# the order of the checks: created_at, contact, msg_id
ops += [["enqueue", x, y, t, P1] for x, y, t in [
    (BAD_CONTACTS[2], BAD_MSGS[2], -1), (BAD_CONTACTS[2], BAD_MSGS[2], 5), (A, BAD_MSGS[2], -1),
    (A, BAD_MSGS[2], 5), (BAD_CONTACTS[2], mid(1), -1), (BAD_CONTACTS[2], mid(1), 5),
    (A, mid(1), I64_MIN), ("", "", -1), ("", "", 0), (A, "", 0)]]
ops += [["enqueue", x, mid(40), 1, P1] for x in BAD_CONTACTS]
ops += [["enqueue", A, x, 1, P1] for x in BAD_MSGS]
ops += [["pending", x] for x in BAD_CONTACTS]
ops += [["pending", A], ["pending", B]]                                       # nothing was added
scenario("queue_enqueue", ops)

# 10. the terminal: the boundary, the partial expiry, can_send, auto_req_bundle_allowed
C0 = 1_794_700_000_000
ma, mb, mc, md = mid_raw(0x10), mid_raw(0x20), mid_raw(0x30), mid_raw(0x40)
ops = [["sq_new"], ["terminal", A, C0], ["can_send", A, C0], ["auto", A, C0]]  # an empty contact
ops += [["enqueue", A, ma, C0, P1], ["enqueue", A, mb, C0 + 1000, P1], ["enqueue", A, mc, C0 + 5000, P3],
        ["enqueue", B, md, C0, P1]]
ops += [["terminal", A, C0], ["can_send", A, C0 + D - 1], ["auto", A, C0 + D - 1], ["pending", A],
        ["terminal", A, C0 + D - 1], ["terminal", A, C0 + D], ["pending", A],
        ["can_send", A, C0 + D], ["auto", A, C0 + D], ["can_send", A, 0], ["can_send", A, C0 + D + 999],
        ["pending", A], ["terminal", A, C0 + D + 1000], ["pending", A], ["terminal", A, C0 + D + 5000],
        ["pending", A], ["terminal", A, C0 + D + 5000], ["pending", B], ["terminal", B, C0 + D - 1],
        ["can_send", B, C0 + D - 1]]
ops += [["terminal", B, C0 + D], ["pending", B], ["can_send", C, C0 + D]]
# the refusals: now first, then the contact
for m in ("terminal", "can_send", "auto"):
    ops += [[m, x, n] for x in [A] + BAD_CONTACTS[:3] for n in NEG[:2]]
    ops += [[m, x, 5] for x in BAD_CONTACTS]
ops += [["pending", A], ["pending", B]]
scenario("queue_terminal", ops)

# 11. several expired rows at once, the order of expiry by created_at then msg_id, ties
ops = [["sq_new"]]
for i, (mm, t) in enumerate([(mid_raw(5), 3), (mid_raw(4), 3), (mid_raw(9), 1), (mid_raw(1), 2),
                             (mid_raw(7), 10 * D), (mid_raw(6), D + 2)]):
    ops.append(["enqueue", A, mm, t, bytes([i]).hex() * 4])
ops += [["pending", A], ["terminal", A, D], ["pending", A], ["terminal", A, D + 1], ["pending", A],
        ["terminal", A, D + 2], ["pending", A], ["terminal", A, D + 3], ["pending", A],
        ["terminal", A, 2 * D + 2], ["pending", A], ["terminal", A, 11 * D], ["pending", A]]
scenario("queue_expiry_order", ops)

# 12. on_keys_received
ops = [["sq_new"], ["on_keys", A, C0, None]]                                  # an empty queue
ops += [["enqueue", A, m_hi, C0 + 10, P1], ["enqueue", A, m_lo, C0 + 10, P2], ["enqueue", A, m_mid, C0, P3],
        ["enqueue", B, m_lo, C0, P1]]
ops += [["on_keys", A, C0 + 100, None], ["pending", A], ["pending", B], ["on_keys", A, C0 + 100, None],
        ["on_keys", B, C0 + 100, None], ["pending", B]]
# a failure of send in the middle: the sent ones are deleted, this and the following remain
ops += [["enqueue", A, m_hi, C0 + 10, P1], ["enqueue", A, m_lo, C0 + 10, P2], ["enqueue", A, m_mid, C0, P3],
        ["enqueue", A, mid_raw(4), C0 + 20, P1]]
ops += [["on_keys", A, C0 + 100, 1], ["pending", A], ["on_keys", A, C0 + 100, 0], ["pending", A],
        ["on_keys", A, C0 + 100, 5], ["pending", A], ["on_keys", A, C0 + 100, None], ["pending", A]]
# the failure of the first send
ops += [["enqueue", A, m_lo, C0, P1], ["enqueue", A, m_hi, C0, P2], ["on_keys", A, C0, 0], ["pending", A],
        ["on_keys", A, C0, None], ["pending", A]]
# the order of the checks: the contact first, then now
ops += [["on_keys", x, n, None] for x in [A] + BAD_CONTACTS for n in (5, -1, I64_MIN)]
ops += [["pending", A]]
scenario("queue_on_keys", ops)

# 13. the terminal blocks on_keys_received; restart_with_new_nonce is the only exit
ops = [["sq_new"]]
ops += [["enqueue", A, ma, C0, P1], ["enqueue", A, mb, C0 + 10 * D, P3], ["enqueue", A, mc, C0 + 20 * D, P2],
        ["enqueue", B, md, C0, P1]]
ops += [["terminal", A, C0 + D - 1], ["pending", A]]                              # not expired yet
ops += [["on_keys", A, C0 + D, None], ["pending", A], ["terminal", A, C0 + D], ["can_send", A, C0 + D],
        ["auto", A, C0 + D], ["on_keys", A, C0 + D + 1, None], ["pending", A],
        ["on_keys", B, C0 + D + 1, None], ["pending", B]]
ops += [["enqueue", A, mid_raw(0x50), C0 + D, P1], ["pending", A], ["on_keys", A, C0 + D + 2, None]]
ops += [["restart", A], ["pending", A], ["restart", A], ["restart", C], ["restart", B], ["pending", B],
        ["can_send", A, C0 + D + 2], ["auto", A, C0 + D + 2]]
# after the restart the remaining WAITING_KEYS rows are sent when not expired
ops += [["on_keys", A, C0 + D + 3, None], ["pending", A], ["terminal", A, C0 + 100 * D]]
# the remaining expired rows of a restarted contact re-enter the terminal
ops += [["sq_new"], ["enqueue", A, ma, C0, P1], ["enqueue", A, mb, C0 + 10 * D, P2],
        ["terminal", A, C0 + D], ["restart", A], ["pending", A], ["terminal", A, C0 + D],
        ["terminal", A, C0 + 10 * D], ["pending", A], ["restart", A], ["restart", A], ["pending", A],
        ["can_send", A, C0 + 10 * D]]
# restart refusals; an enqueue after the restart reuses a deleted msg_id
ops += [["restart", x] for x in BAD_CONTACTS]
ops += [["enqueue", A, ma, C0 + 11 * D, P1], ["enqueue", A, ma, C0 + 11 * D, P1], ["pending", A]]
scenario("queue_terminal_restart", ops)

# 14. contacts are independent; the same msg_id; the huge created_at
ops = [["sq_new"], ["enqueue", A, mid(1), 100, P1], ["enqueue", B, mid(1), 100, P2],
       ["enqueue", C, mid(1), I64_MAX, P3], ["terminal", A, 100 + D], ["terminal", B, 100 + D - 1],
       ["terminal", C, I64_MAX], ["on_keys", B, 100 + D - 1, None], ["pending", A], ["pending", B],
       ["pending", C], ["restart", A], ["pending", A], ["on_keys", C, I64_MAX, None], ["pending", C],
       ["terminal", C, I64_MAX]]
scenario("queue_contacts", ops)

# 15. the empty payload and the byte payloads are passed to send unchanged
ops = [["sq_new"], ["enqueue", A, mid_raw(1), 1, ""], ["enqueue", A, mid_raw(2), 2, "00"],
       ["enqueue", A, mid_raw(3), 3, bytes(range(256)).hex()], ["on_keys", A, 10, None], ["pending", A]]
scenario("queue_payloads", ops)

doc = {"about": "task 226 Python reference, synthetic data (gen_proto_226.py)",
       "constants": {"QUEUE_DAYS_MS": D, "I64_MAX": I64_MAX},
       "scenarios": scenarios}
with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    json.dump(doc, f, indent=1)
    f.write("\n")
print("scenarios", len(scenarios), "ops", sum(len(x["ops"]) for x in scenarios))
