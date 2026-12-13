"""Task 227 (step 5.5 part 2): the Python reference for the persistence of the outgoing queue
(myrtana_proto::outbox::SendQueue over a real keystore file).

Usage:  python -B -I gen_proto_227.py <dir-with-crypto-v2> <output.json>

<dir-with-crypto-v2> is the format 2 Python tree (outbox.py, storage.py, ...). Synthetic data only.
A scenario is a list of operations ("ops"); the script executes them on the real outbox.SendQueue
over a real KeyStore file in a temporary directory (closed and opened again by "reopen") and writes
the result of every operation as a string ("res"). The Rust test replays the same ops and compares.

The nonces of the payload AEAD (os.urandom) are replaced by a fixed sequence.

Result strings:  ok | b:0/b:1 | i:<int> | err:<exception text> |
  p:<msg_id>,<status>,<created>;... (pending) |
  g:<status>,<created>,<payload hex or none> (send_queue_get) |
  l:<msg_id>,... (on_keys_received: the sent list) followed by "|c:<msg_id>=<payload>,..."
  (the calls of send, in order); a failure of send: "send_err|c:...".
Only pending (msg_id, status, created), the returns, the calls of send and the texts of the refusals
are compared: ver and the blob are not.
"""
import hashlib
import json
import os
import sqlite3
import sys
import tempfile

V2, OUT = sys.argv[1], sys.argv[2]
sys.path.insert(0, V2)
import test_fastsync  # noqa: F401,E402
import outbox  # noqa: E402
import storage  # noqa: E402

PASSWORD = "proto227-synthetic-password-xyz"
SALT = bytes(range(16))
D = outbox.QUEUE_DAYS_MS

_counter = [0]


def fixed_urandom(n):
    """A fixed sequence instead of the CSPRNG: BE64(counter) padded with 0xA5 (as the Rust test)."""
    _counter[0] += 1
    return (_counter[0].to_bytes(8, "big") + b"\xa5" * 16)[:n]


os.urandom = fixed_urandom


def sha(s):
    return hashlib.sha256(s.encode()).digest()


def cid(n):
    return sha("proto227-contact-" + n).hex()


def mid_raw(b):
    """A 16-byte id with a chosen first byte (to order by msg_id)."""
    return (bytes([b]) + bytes(15)).hex()


A, B = cid("A"), cid("B")
M1, M2, M3 = mid_raw(1), mid_raw(2), mid_raw(3)
FIRST, SECOND = b"first".hex(), b"second".hex()


class Runner:
    def __init__(self):
        self.tmp = None
        self.store = None
        self.path = None
        self.sq = None
        self.sq_new()

    def close(self):
        if self.store is not None:
            self.store.close()
        self.tmp.cleanup()

    def sq_new(self):
        if self.store is not None:
            self.store.close()
            self.tmp.cleanup()
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "k.sqlite")
        self.store = storage.KeyStore.create(self.path, PASSWORD, salt=SALT)
        self.sq = outbox.SendQueue(self.store)

    def run(self, op):
        try:
            return self._run(op)
        except Exception as e:  # noqa: BLE001 - the text of every refusal is the result
            return "err:" + str(e)

    @staticmethod
    def _b(x):
        return "b:1" if x else "b:0"

    def _sql(self, f):
        db = sqlite3.connect(self.path)
        try:
            f(db)
            db.commit()
        finally:
            db.close()

    def _run(self, op):
        name, a = op[0], op[1:]
        h = bytes.fromhex
        if name == "sq_new":
            self.sq_new()
            return "ok"
        if name == "reopen":
            self.store.close()
            self.store = storage.KeyStore.open(self.path, PASSWORD)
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
        if name == "get":
            s, c, p = self.store.send_queue_get(h(a[0]), h(a[1]))
            return "g:%s,%d,%s" % (s, c, "none" if p is None else bytes(p).hex())
        if name == "corrupt_row_mac":   # every row of the table: row_mac = 32 zero bytes
            self._sql(lambda db: db.execute("UPDATE send_queue SET row_mac = zeroblob(32)"))
            return "ok"
        if name == "corrupt_state":
            self._sql(lambda db: db.execute(
                "UPDATE meta SET value = zeroblob(32) WHERE name = 'send_queue_state_mac'"))
            return "ok"
        if name == "corrupt_payload":   # the last byte of the blob is flipped, row_mac and state MAC recomputed
            key = self.store._status_mac_key
            c, m = h(a[0]), h(a[1])

            def f(db):
                st, cr, blob, ver = db.execute(
                    "SELECT status, created_at_ms, payload, ver FROM send_queue"
                    " WHERE contact_id = ? AND msg_id = ?", (c, m)).fetchone()
                blob = bytes(blob[:-1]) + bytes([blob[-1] ^ 0x01])
                mac = storage.send_queue_row_mac(key, c, m, st, cr, ver, blob)
                db.execute("UPDATE send_queue SET payload = ?, row_mac = ? WHERE contact_id = ?"
                           " AND msg_id = ?", (blob, mac, c, m))
                macs = [r[0] for r in db.execute(
                    "SELECT row_mac FROM send_queue ORDER BY contact_id, msg_id")]
                db.execute("UPDATE meta SET value = ? WHERE name = 'send_queue_state_mac'",
                           (storage.send_queue_state_mac(key, macs),))
            self._sql(f)
            return "ok"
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


# 1. the main flow of the report: M2 (created 2000) and M1 (created 1000), restarts between steps
ops = [["sq_new"], ["enqueue", A, M2, 2000, SECOND], ["enqueue", A, M1, 1000, FIRST],
       ["reopen"], ["pending", A], ["get", A, M1], ["get", A, M2],
       ["on_keys", A, 3000, 1],                      # send fails on the second row (M2): M1 is gone
       ["pending", A], ["reopen"], ["pending", A], ["get", A, M1], ["get", A, M2],
       ["on_keys", A, 3000, None], ["pending", A], ["reopen"], ["pending", A],
       ["get", A, M2],                               # a sent row is deleted
       ["enqueue", A, M1, 1000, FIRST],              # a deleted msg_id can be queued again
       ["enqueue", A, M1, 1000, FIRST],              # a queued one cannot
       ["pending", A], ["reopen"], ["pending", A], ["on_keys", A, 3000, None], ["pending", A]]
scenario("persist_flow", ops)

# 2. the terminal state survives a restart; the exit is only the explicit restart
ops = [["sq_new"], ["enqueue", A, M1, 1000, FIRST], ["enqueue", A, M2, 1000 + D + 100, SECOND],
       ["reopen"], ["can_send", A, 1000 + D - 1], ["terminal", A, 1000 + D], ["get", A, M1],
       ["get", A, M2], ["pending", A], ["reopen"], ["pending", A], ["can_send", A, 1000 + D + 1],
       ["auto", A, 1000 + D + 1], ["on_keys", A, 1000 + D + 200, None], ["pending", A],
       ["restart", A], ["pending", A], ["reopen"], ["can_send", A, 1000 + D + 200],
       ["on_keys", A, 1000 + D + 200, None], ["pending", A], ["restart", A]]
scenario("persist_terminal", ops)

# 3. the boundary created + 518400000 inclusive, over restarts
ops = [["sq_new"], ["enqueue", A, M1, 1000, FIRST], ["reopen"],
       ["terminal", A, 1000 + D - 1], ["pending", A], ["reopen"],
       ["terminal", A, 1000 + D], ["pending", A], ["reopen"], ["terminal", A, 0], ["get", A, M1]]
scenario("persist_boundary", ops)

# 4. the order (created_at_ms, msg_id) with an equal created and over restarts
ops = [["sq_new"], ["enqueue", A, M3, 500, "03"], ["enqueue", A, M1, 500, "01"],
       ["enqueue", A, M2, 500, "02"], ["enqueue", A, mid_raw(0x10), 400, "10"],
       ["enqueue", B, mid_raw(0x01), 1, "ff"], ["reopen"], ["pending", A], ["pending", B],
       ["on_keys", A, 600, 2], ["reopen"], ["pending", A], ["on_keys", A, 600, None], ["pending", A],
       ["pending", B]]
scenario("persist_order", ops)

# 5. a damaged row_mac (rows: N), also on a reopened store
ops = [["sq_new"], ["enqueue", A, M1, 1000, FIRST], ["enqueue", A, M2, 2000, SECOND],
       ["corrupt_row_mac"], ["pending", A], ["get", A, M1], ["terminal", A, 3000],
       ["on_keys", A, 3000, None], ["enqueue", A, M3, 3000, "03"], ["restart", A]]
scenario("corrupt_row_mac", ops)

# 6. a damaged state MAC in meta
ops = [["sq_new"], ["enqueue", A, M1, 1000, FIRST], ["enqueue", A, M2, 2000, SECOND],
       ["corrupt_state"], ["pending", A], ["get", A, M1], ["get", A, M3], ["terminal", A, 3000],
       ["on_keys", A, 3000, None], ["enqueue", A, M3, 3000, "03"], ["restart", A]]
scenario("corrupt_state", ops)

# 7. a damaged payload (row_mac and state MAC recomputed): the AEAD refuses
ops = [["sq_new"], ["enqueue", A, M1, 1000, FIRST], ["corrupt_payload", A, M1],
       ["pending", A], ["get", A, M1], ["on_keys", A, 3000, None], ["pending", A]]
scenario("corrupt_payload", ops)

# 8. a reopen after the damage
ops = [["sq_new"], ["enqueue", A, M1, 1000, FIRST], ["corrupt_state"], ["reopen"]]
scenario("corrupt_state_reopen", ops)

doc = {"about": "task 227 Python reference, synthetic data (gen_proto_227.py)",
       "constants": {"QUEUE_DAYS_MS": D},
       "scenarios": scenarios}
with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    json.dump(doc, f, indent=1)
    f.write("\n")
print("scenarios", len(scenarios), "ops", sum(len(x["ops"]) for x in scenarios))
