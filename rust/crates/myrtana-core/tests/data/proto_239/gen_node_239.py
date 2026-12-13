"""Generator of py_node_239.json (task 239 of the Rust port): the Python reference of the network assembly of
the node in open_node / close_node (core_entry.py, node_layer.py, onion_transport.py): what is started, in which
order, what is stopped, in which order, the refusals, the reopening, the address of the node, the log event
STORE_INTEGRITY_FAILED.

Run (from any directory outside crypto\\v2):
  set MYRTANA_TOR_PATH=C:\\...\\tor.exe
  python -B -I gen_node_239.py <crypto\\v2 directory> <output>
with PYTHONDONTWRITEBYTECODE=1. The modules of crypto\\v2 are imported unchanged; nothing is written next to
them. Without MYRTANA_TOR_PATH the script stops (the real-Tor scenarios need a real Tor). Fake Tor / fake SOCKS
(as test_b2_n1 / test_b2_n2) for everything except the two "real_tor" records.

Synthetic data: the node seeds are bytes(range(0..63)) (as the Python tests); the contact is a synthetic key.
Keys and onion addresses are written ONLY as SHA-256 (lowercase hex, as text), never as values. The real-Tor
records use a random node seed (as test_nettest) and hold only flags. A temporary directory with a random
name holds the stores; its name and the password are never written to the output.
Determinism: the output is the same bytes on every run.

Format: as py_onion_233.json / py_core_238.json: a JSON array of flat objects, one field per line, fields always in
FIELDS order (id, kind, a..h). Every value of a..h is null or a string of lowercase hex of the UTF-8 bytes of a text
(numbers and flags are decimal texts, "1"/"0" for booleans; lists joined by ","; flags "n1,n2,..."); id and kind
are plain ASCII. "flags" = node_open,tor,listener,socks,outgoing,link (state objects present, "1"/"0").
"events" = the ordered labels of the network assembly, joined by ",":
  node.open tor.start link.build outgoing.build timer.start socks.start listener.start listener.publish
  (and on stop) outgoing.close socks.stop listener.stop tor.stop link.close node.close
Records, by `kind`:

  open    a=scenario, b=reply JSON | error code, c=events, d=flags, e=detail1, f=detail2, g=detail3, h=detail4
  close   a=scenario, b=reply JSON | error code, c=events, d=flags after, e..h = details
  reopen  a=scenario, b=reply of the first open | code, c=events of the whole sequence, d=flags at the end,
          e..h = details (counts of tor / socks starts and stops, same seed, same address, rows kept)
  addr    a=case, b=SHA-256 of the address | flag, c..h = details
"""
import hashlib
import json
import logging
import os
import re
import shutil
import sqlite3
import sys
import tempfile
import threading
from unittest import mock

V2 = sys.argv[1]
OUT = sys.argv[2]
sys.path.insert(0, V2)

if not os.environ.get("MYRTANA_TOR_PATH", "").strip():
    sys.exit("MYRTANA_TOR_PATH is not set: the reference needs a real Tor")

import test_fastsync  # noqa: E402,F401  (as the Python tests: fsync-free SQLite)
import card  # noqa: E402
import core_entry  # noqa: E402
import core_ipc  # noqa: E402
import derive  # noqa: E402
import ed25519_lib  # noqa: E402
import node_layer  # noqa: E402
import onion_transport  # noqa: E402
import storage  # noqa: E402
import tor_control  # noqa: E402
import local_ipc  # noqa: E402

FIELDS = ["id", "kind", "a", "b", "c", "d", "e", "f", "g", "h"]
records = []
counts = {}


def hx(v):
    if v is None:
        return None
    if isinstance(v, bool):
        v = "1" if v else "0"
    if isinstance(v, int):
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


def sha(v):
    if isinstance(v, str):
        v = v.encode("utf-8")
    return hashlib.sha256(bytes(v)).hexdigest()


def b(x):
    return "1" if x else "0"


PASSWORD = "password-synthetic-239"
WRONG = "wrong-synthetic-239-xx"
SALT = bytes(range(16))
SEEDS = (bytes(range(32)), bytes(range(32, 64)))
IK_K = ed25519_lib.public_from_seed(bytes(range(64, 96)))
ONION_K = card.onion_address_from_pubkey(ed25519_lib.public_from_seed(bytes(range(180, 212))))
T0 = 1_800_000_000_000
TMP = tempfile.mkdtemp(prefix="myrt-gen239-")
_n = [0]
EV = []           # the ordered labels
MUTE = [False]


def ev(label):
    if not MUTE[0] and (threading.current_thread() is MAIN
                        or threading.current_thread().name.startswith(node_layer.NODE_OWNER_PREFIX)):
        EV.append(label)


MAIN = threading.current_thread()


def spy(obj, name, label):
    orig = getattr(obj, name)

    def wrapper(*a, **kw):
        ev(label)
        return orig(*a, **kw)
    wrapper.__name__ = name
    setattr(obj, name, wrapper)


spy(node_layer.NodeLayer, "open", "node.open")
spy(node_layer.NodeLayer, "close", "node.close")
spy(core_entry, "_build_link", "link.build")
spy(core_entry, "_build_outgoing", "outgoing.build")
spy(core_entry, "_start_timer", "timer.start")
spy(core_entry, "_close_outgoing", "outgoing.close")
spy(core_entry, "_close_link_secrets", "link.close")
spy(onion_transport.OnionListener, "start", "listener.start")
spy(onion_transport.OnionListener, "stop", "listener.stop")
spy(onion_transport.OnionListener, "publish", "listener.publish")
LISTENER_KW = []
_orig_init = onion_transport.OnionListener.__init__


def _init(self, *a, **kw):
    LISTENER_KW.append(kw)
    _orig_init(self, *a, **kw)


onion_transport.OnionListener.__init__ = _init


class Net:
    """One node of a scenario: the core state, the fakes, the store."""

    def __init__(self, seeds=SEEDS, store=True, tor_start_fail=False, factory_fail=False, socks_fail=False,
                 publish_fail=0, real=False):
        _n[0] += 1
        self.path = os.path.join(TMP, "n%d.db" % _n[0])
        self.state = core_entry.CoreState()
        self.t = T0
        self.state.clock = lambda: self.t
        self.tors = []
        self.socks = []
        self.seeds_seen = []
        self.tor_start_fail = tor_start_fail
        self.factory_fail = factory_fail
        self.socks_fail = socks_fail
        self.publish_fail = publish_fail
        self.publish_calls = 0
        self.stop_raises = {}
        if not real:
            self.state.tor_factory = self._tor_factory
            self.state.socks_factory = self._socks_factory
        self.h = core_entry.handlers(self.state)
        if store:
            ks = storage.KeyStore.create(self.path, PASSWORD, salt=SALT, node_seeds=seeds)
            try:
                if seeds is not None:
                    ks.address_book_add(IK_K, ONION_K, "Kate", 1)
            finally:
                ks.close()

    def _tor_factory(self, seed):
        if self.factory_fail:
            raise RuntimeError("secret-factory")
        self.seeds_seen.append(bytes(seed))
        net = self

        class FakeTor:
            def __init__(self):
                self.stopped = 0
                self.started = 0
                self.published = 0
                self.onion_address = tor_control.TorNode(onion_seed=bytes(seed))._onion_address

            def start(self):
                ev("tor.start")
                self.started += 1
                if net.tor_start_fail:
                    raise RuntimeError("secret-start")

            def stop(self):
                ev("tor.stop")
                self.stopped += 1
                if net.stop_raises.get("tor"):
                    raise RuntimeError("secret-stop")

            def publish(self, ports=None):
                self.published += 1
                net.publish_calls += 1
                if net.publish_fail > 0:
                    net.publish_fail -= 1
                    raise RuntimeError("secret-publish")
                return "fakeservice"
        t = FakeTor()
        self.tors.append(t)
        return t

    def _socks_factory(self):
        net = self

        class FakeSocks:
            def __init__(self):
                self.started = 0
                self.stopped = 0

            def start(self):
                ev("socks.start")
                self.started += 1
                if net.socks_fail:
                    raise onion_transport.TransportError("tor did not open the SOCKS port")
                return 41000 + len(net.socks)

            def stop(self):
                ev("socks.stop")
                self.stopped += 1
        s = FakeSocks()
        self.socks.append(s)
        return s

    def call(self, cmd, **args):
        with mock.patch.dict(os.environ, {"MYRTANA_STORE_PATH": self.path}):
            return self.dispatch(cmd, args)

    def dispatch(self, cmd, args):
        disp = core_ipc.Dispatcher(self.h)
        data = json.dumps(dict(args, cmd=cmd)).encode("utf-8")
        return disp.handle(data, peer=core_ipc.Peer(role=local_ipc.ROLE_WINDOW)).decode("utf-8")

    def flags(self):
        s = self.state
        return ",".join(b(x) for x in (s.node_open(), s.tor is not None, s.listener is not None,
                                       s.socks is not None, s.outgoing is not None, s.link is not None))

    def events(self):
        out = ",".join(EV)
        del EV[:]
        return out

    def shutdown(self):
        MUTE[0] = True
        try:
            self.state.close_all()
        except Exception:  # noqa: BLE001
            pass
        MUTE[0] = False


def code(rep):
    d = json.loads(rep)
    return "ok" if d.get("ok") is True else d.get("code")


def done(net):
    net.shutdown()
    del EV[:]


# ---------------------------------------------------------------- constants (open)
for name, v in (("PUBLISH_MAX_FAILURES", core_entry.PUBLISH_MAX_FAILURES),
                ("PUBLISH_RETRY_MS", core_entry.PUBLISH_RETRY_MS),
                ("SOCKS_RETRY_MS", core_entry.SOCKS_RETRY_MS),
                ("LISTENER_MAX_CONNECTIONS", core_entry.LISTENER_MAX_CONNECTIONS),
                ("LISTENER_READ_TIMEOUT_S", core_entry.LISTENER_READ_TIMEOUT_S),
                ("LISTENER_CONN_LIFETIME_S", core_entry.LISTENER_CONN_LIFETIME_S),
                ("LISTENER_MAX_FRAMES_PER_CONN", core_entry.LISTENER_MAX_FRAMES_PER_CONN),
                ("LISTENER_IDLE_TIMEOUT_S", core_entry.LISTENER_IDLE_TIMEOUT_S),
                ("NODE_OWNER_PREFIX", node_layer.NODE_OWNER_PREFIX)):
    rec("open", "const:" + name, v)

# ---------------------------------------------------------------- open: success
net = Net()
del LISTENER_KW[:]
rep = net.call("open_node", password=PASSWORD)
kw = LISTENER_KW[0] if LISTENER_KW else {}
rec("open", "open_ok", rep, net.events(), net.flags(), sha(net.seeds_seen[0]),
    "%d,%d,%d" % (net.tors[0].started, net.tors[0].published, net.socks[0].started),
    "%s,%s,%s,%s,%s" % (kw.get("max_connections"), kw.get("read_timeout"), kw.get("max_conn_lifetime"),
                        kw.get("max_frames"), kw.get("idle_timeout")),
    "%d,%d,%d" % (net.state.publish_failures, len(LISTENER_KW), len(net.tors)))
rec("open", "open_ok_seed_is_second_node_seed", b(net.seeds_seen[0] == SEEDS[1]), sha(SEEDS[1]),
    b(net.seeds_seen[0] != SEEDS[0]))
rec("open", "open_ok_node_usable", json.loads(net.call("pending_hard_reset")).get("count"),
    net.call("queue", contact=IK_K.hex()))
rep = net.call("open_node", password=PASSWORD)
rec("open", "open_while_open", rep, net.events(), net.flags(), len(net.tors), len(net.socks))
done(net)

# ---------------------------------------------------------------- open: refusals
net = Net()
rep = net.call("open_node", password=WRONG)
rec("open", "open_wrong_password_before_network", rep, net.events(), net.flags(),
    "%d,%d" % (len(net.tors), len(net.socks)),
    b(WRONG in rep), b(PASSWORD in rep), b(net.path in rep))
rep = net.call("pending_hard_reset")
rec("open", "open_wrong_password_node_closed", rep, net.events(), net.flags())
done(net)

net = Net(seeds=None)
rep = net.call("open_node", password=PASSWORD)
rec("open", "open_no_seeds", rep, net.events(), net.flags(), len(net.tors), len(net.socks))
done(net)

net = Net(store=False)
rep = net.call("open_node", password=PASSWORD)
rec("open", "open_no_store_file", rep, net.events(), net.flags(), len(net.tors), b(net.path in rep))
done(net)

net = Net(tor_start_fail=True)
rep = net.call("open_node", password=PASSWORD)
rec("open", "open_tor_start_failed", rep, net.events(), net.flags(),
    "%d,%d,%d" % (len(net.tors), net.tors[0].started, net.tors[0].stopped), len(net.socks),
    b("secret-start" in rep), b(PASSWORD in rep))
rep = net.call("pending_hard_reset")
rec("open", "open_tor_start_failed_node_closed", rep, net.events(), net.flags(), b(net.state.tor is None),
    b(net.state.link is None), b(net.state.outgoing is None))
done(net)

net = Net(factory_fail=True)
rep = net.call("open_node", password=PASSWORD)
rec("open", "open_tor_factory_failed", rep, net.events(), net.flags(), len(net.tors), len(net.socks),
    b("secret-factory" in rep))
done(net)

# publication refused at open: the node stays open, no listener (first failure)
net = Net(publish_fail=1)
rep = net.call("open_node", password=PASSWORD)
rec("open", "open_publish_failed_node_stays_open", rep, net.events(), net.flags(),
    "%d,%d" % (net.state.publish_failures, net.publish_calls), b(net.state.publish_attempt_ms == T0),
    b("secret-publish" in rep), "%d,%d" % (net.tors[0].started, net.tors[0].stopped))
done(net)

# the second Tor (SOCKS) refused at open: the node stays open, the listener is up
net = Net(socks_fail=True)
rep = net.call("open_node", password=PASSWORD)
rec("open", "open_socks_failed_node_stays_open", rep, net.events(), net.flags(),
    "%d,%d" % (len(net.socks), net.socks[0].started), "%d,%s" % (net.socks[0].stopped, net.state.socks_attempt_ms),
    b(net.state.listener is not None), net.state.publish_failures)
# repeat window of the second process: before / at SOCKS_RETRY_MS, by state.clock()
net.t = T0 + core_entry.SOCKS_RETRY_MS - 1
core_entry._ensure_socks(net.state)
n_before = len(net.socks)
net.t = T0 + core_entry.SOCKS_RETRY_MS
core_entry._ensure_socks(net.state)
n_at = len(net.socks)
net.socks_fail = False
net.t += core_entry.SOCKS_RETRY_MS
ok = core_entry._ensure_socks(net.state)
rec("open", "socks_retry_window", n_before, n_at, b(ok), len(net.socks), net.flags(), net.events())
done(net)

# publication retry with the window of 10 s and the auto-close at the third failure
net = Net(publish_fail=1)
net.call("open_node", password=PASSWORD)
del EV[:]
seq = []
net.t = T0 + core_entry.PUBLISH_RETRY_MS - 1


def send_args():
    return net.call("send", contact=IK_K.hex(), text="hello")


rep = send_args()
seq.append("early:%s:%d:%d" % (json.loads(rep).get("status"), net.publish_calls, net.state.publish_failures))
net.t = T0 + core_entry.PUBLISH_RETRY_MS
net.publish_fail = 1
rep = send_args()
seq.append("at_window:%s:%d:%d" % (json.loads(rep).get("status"), net.publish_calls, net.state.publish_failures))
net.t += core_entry.PUBLISH_RETRY_MS
net.publish_fail = 1
rep = send_args()
seq.append("third:%s:%d:%d" % (code(rep), net.publish_calls, net.state.publish_failures))
rec("open", "publish_retry_to_autoclose", "|".join(seq), net.events(), net.flags(),
    "%d,%d" % (net.tors[0].started, net.tors[0].stopped), b(net.state.tor is None),
    b(net.state.listener is None), net.state.publish_failures)
done(net)

net = Net(publish_fail=2)
net.call("open_node", password=PASSWORD)
net.t += core_entry.PUBLISH_RETRY_MS
rep = net.call("send")
seq1 = (code(rep), net.state.publish_failures)
net.t += core_entry.PUBLISH_RETRY_MS
rep = net.call("send")
rec("open", "publish_retry_success_resets", "%s:%d" % seq1, code(rep), net.flags(), net.state.publish_failures,
    net.publish_calls, "%d,%d" % (net.tors[0].started, net.tors[0].stopped))
done(net)

# ---------------------------------------------------------------- open: STORE_INTEGRITY_FAILED
LOGS = []


class Cap(logging.Handler):
    def emit(self, record):
        if record.name == "myrtana.protocol":   # the integrity events; other loggers are not part of the reference
            LOGS.append((record.name, record.levelname, record.getMessage()))


root = logging.getLogger()
cap = Cap(level=logging.DEBUG)
old_level = root.level
root.setLevel(logging.DEBUG)
root.addHandler(cap)


def integrity_case(name, damage):
    net = Net()
    conn = sqlite3.connect(net.path)
    try:
        damage(conn)
        conn.commit()
    finally:
        conn.close()
    del LOGS[:]
    rep = net.call("open_node", password=PASSWORD)
    rows = list(LOGS)
    text = " ".join(r[2] for r in rows)
    rec("open", "integrity:" + name, rep, net.events(), net.flags(), len(rows),
        "|".join("%s/%s/%s" % r for r in rows),
        b(PASSWORD in text or PASSWORD in rep), b(net.path in text or net.path in rep
                                                   or os.path.basename(TMP) in text),
        len(net.tors))
    done(net)


integrity_case("table_dropped", lambda c: c.execute("DROP TABLE msg_id_cache"))
integrity_case("column_renamed", lambda c: c.execute("ALTER TABLE prekeys RENAME COLUMN row_mac TO row_mac_x"))

net = Net()
del LOGS[:]
net.call("open_node", password=WRONG)
rec("open", "integrity:none_on_wrong_password", len(LOGS), "|".join("%s/%s/%s" % r for r in LOGS))
done(net)
net = Net()
del LOGS[:]
net.call("open_node", password=PASSWORD)
net.call("close_node")
rec("open", "integrity:none_on_normal_open_close", len(LOGS), "|".join("%s/%s/%s" % r for r in LOGS))
done(net)
root.removeHandler(cap)
root.setLevel(old_level)

# ---------------------------------------------------------------- close
net = Net()
net.call("open_node", password=PASSWORD)
del EV[:]
rep = net.call("close_node")
rec("close", "close_ok_order", rep, net.events(), net.flags(),
    "%d,%d" % (net.tors[0].started, net.tors[0].stopped),
    "%d,%d" % (net.socks[0].started, net.socks[0].stopped),
    b(net.state.link is None and net.state.outgoing is None and net.state.tor is None),
    "%d,%d" % (net.state.publish_failures, 0 if net.state.publish_attempt_ms is None else 1))
rep = net.call("close_node")
rec("close", "close_twice", rep, net.events(), net.flags())
rep = net.call("pending_hard_reset")
rec("close", "commands_after_close", rep, net.events(), net.flags())
done(net)

net = Net(publish_fail=1)
net.call("open_node", password=PASSWORD)
del EV[:]
rep = net.call("close_node")
rec("close", "close_without_listener", rep, net.events(), net.flags(),
    "%d,%d" % (net.tors[0].started, net.tors[0].stopped), net.state.publish_failures)
done(net)

net = Net(socks_fail=True)
net.call("open_node", password=PASSWORD)
del EV[:]
rep = net.call("close_node")
rec("close", "close_without_socks", rep, net.events(), net.flags(),
    "%d,%d" % (net.tors[0].started, net.tors[0].stopped), "%d,%d" % (net.socks[0].started, net.socks[0].stopped))
done(net)

# errors of stopping are swallowed, the rest is still stopped in order
net = Net()
net.call("open_node", password=PASSWORD)
net.stop_raises["tor"] = True
del EV[:]
rep = net.call("close_node")
rec("close", "close_tor_stop_raises", rep, net.events(), net.flags(), b("secret-stop" in rep),
    net.tors[0].stopped)
net.stop_raises.clear()
done(net)

net = Net()
net.call("open_node", password=PASSWORD)
orig_stop = onion_transport.OnionListener.stop


def boom_stop(self, *a, **kw):
    ev("listener.stop")
    raise RuntimeError("secret-listener-stop")


onion_transport.OnionListener.stop = boom_stop
del EV[:]
rep = net.call("close_node")
onion_transport.OnionListener.stop = orig_stop
rec("close", "close_listener_stop_raises", rep, net.events(), net.flags(), b("secret-listener-stop" in rep),
    "%d,%d" % (net.tors[0].started, net.tors[0].stopped))
done(net)

# close_all of the state (as the process shutdown) = the same order
net = Net()
net.call("open_node", password=PASSWORD)
del EV[:]
net.state.close_all()
rec("close", "close_all_order", "-", net.events(), net.flags())
net.state.close_all()
rec("close", "close_all_twice", "-", net.events(), net.flags())
done(net)

# auto-close at the third failed publication: same stop order as close
net = Net(publish_fail=3)
net.call("open_node", password=PASSWORD)
net.t += core_entry.PUBLISH_RETRY_MS
net.call("send", contact=IK_K.hex(), text="x")
del EV[:]
net.t += core_entry.PUBLISH_RETRY_MS
rep = net.call("send", contact=IK_K.hex(), text="x")
rec("close", "autoclose_order", rep, net.events(), net.flags(),
    "%d,%d" % (net.tors[0].started, net.tors[0].stopped), "%d,%d" % (net.socks[0].started, net.socks[0].stopped),
    net.state.publish_failures, net.publish_calls)
done(net)

# ---------------------------------------------------------------- reopen
net = Net()
rep1 = net.call("open_node", password=PASSWORD)
net.call("send", contact=IK_K.hex(), text="queued")        # may be sent to nobody: stored in the queue
q1 = net.call("queue", contact=IK_K.hex())
net.call("close_node")
rep2 = net.call("open_node", password=PASSWORD)
q2 = net.call("queue", contact=IK_K.hex())
rec("reopen", "reopen_ok", rep1, net.events(), net.flags(),
    "%d,%d" % (len(net.tors), len(net.socks)),
    b(net.seeds_seen[0] == net.seeds_seen[1] == SEEDS[1]),
    b(net.tors[0].onion_address == net.tors[1].onion_address),
    "%s|%s" % (rep2, "same" if q1 == q2 else "differ"),
    "%d,%d,%d,%d" % (net.tors[0].stopped, net.tors[1].started, net.socks[0].stopped, net.socks[1].started))
done(net)

net = Net(tor_start_fail=True)
rep1 = net.call("open_node", password=PASSWORD)
net.tor_start_fail = False
rep2 = net.call("open_node", password=PASSWORD)
rec("reopen", "reopen_after_tor_failure", rep1, net.events(), net.flags(), len(net.tors),
    rep2, b(net.state.listener is not None),
    b(net.tors[0].onion_address == net.tors[1].onion_address))
done(net)

net = Net()
rep1 = net.call("open_node", password=WRONG)
rep2 = net.call("open_node", password=PASSWORD)
rec("reopen", "reopen_after_wrong_password", rep1, net.events(), net.flags(), len(net.tors), rep2,
    len(net.socks))
done(net)

net = Net(publish_fail=3)
net.call("open_node", password=PASSWORD)
net.t += core_entry.PUBLISH_RETRY_MS
net.call("send", contact=IK_K.hex(), text="x")
net.t += core_entry.PUBLISH_RETRY_MS
rep1 = net.call("send", contact=IK_K.hex(), text="x")
rep2 = net.call("open_node", password=PASSWORD)
rec("reopen", "reopen_after_autoclose", rep1, net.events(), net.flags(), len(net.tors), rep2,
    b(net.state.listener is not None), net.state.publish_failures,
    b(net.tors[0].onion_address == net.tors[1].onion_address))
done(net)

net = Net()
reps = []
for i in range(3):
    reps.append(code(net.call("open_node", password=PASSWORD)))
    reps.append(code(net.call("close_node")))
rec("reopen", "open_close_three_times", ",".join(reps), net.events(), net.flags(),
    "%d,%d" % (len(net.tors), len(net.socks)),
    ",".join("%d%d" % (t.started, t.stopped) for t in net.tors),
    ",".join("%d%d" % (s.started, s.stopped) for s in net.socks),
    b(len({t.onion_address for t in net.tors}) == 1))
done(net)

# ---------------------------------------------------------------- addr
seed = SEEDS[1]
keys = derive.derive_onion_keys(seed)
a1 = tor_control.TorNode(onion_seed=seed)._onion_address
a2 = tor_control.TorNode(onion_seed=seed)._onion_address
other = tor_control.TorNode(onion_seed=SEEDS[0])._onion_address
rec("addr", "address_of_onion_seed", sha(a1), b(a1 == a2), b(a1 == keys.onion_address),
    b(re.fullmatch(r"[a-z2-7]{56}\.onion", a1) is not None), b(a1 != other), len(a1))
net = Net()
net.call("open_node", password=PASSWORD)
a_open = net.tors[0].onion_address
net.call("close_node")
net.call("open_node", password=PASSWORD)
rec("addr", "address_open_close_open", sha(a_open), b(a_open == a1), b(net.tors[1].onion_address == a1))
done(net)

# ---------------------------------------------------------------- real Tor (random node seed, flags only)
real_seeds = (os.urandom(32), os.urandom(32))
net = Net(seeds=real_seeds, real=True)
rep = net.call("open_node", password=PASSWORD)
s = net.state
addr1 = s.tor._onion_address if s.tor is not None else ""
proc = getattr(s.tor, "_proc", None)
sproc = getattr(s.socks, "_proc", None)
rec("open", "real_tor_open", rep, net.events(), net.flags(),
    b(re.fullmatch(r"[a-z2-7]{56}\.onion", addr1) is not None),
    b(proc is not None and proc.poll() is None), b(sproc is not None and sproc.poll() is None),
    b(type(s.socks_port) is int and s.socks_port > 0))
net.call("close_node")
rec("close", "real_tor_close", net.flags(), b(proc is not None and proc.poll() is not None),
    b(sproc is not None and sproc.poll() is not None), b(s.tor is None and s.socks is None and s.listener is None))
rep2 = net.call("open_node", password=PASSWORD)
addr2 = s.tor._onion_address if s.tor is not None else ""
rec("reopen", "real_tor_reopen", rep2, "-", net.flags(), b(addr1 != "" and addr1 == addr2),
    b(s.tor is not None and s.tor is not None and s.tor._proc is not proc))
net.call("close_node")
rec("addr", "real_tor_address_same_after_reopen", b(addr1 == addr2), b(addr1.endswith(".onion")),
    b(addr1 == tor_control.TorNode(onion_seed=real_seeds[1])._onion_address))
done(net)

shutil.rmtree(TMP, ignore_errors=True)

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
