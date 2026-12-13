"""Generator of py_ipc_236.json (task 236, stages 7.1-7.5 of the Rust port): the Python reference of
the window <-> core channel: roles, FORBIDDEN_ROLE, ERR_CORE_BUSY (15 s), every channel error text,
the peer (SID) check and the window-role decision.

Run (from any directory outside crypto\\v2):
  python -B -I gen_ipc_236.py <crypto\\v2 directory> <tools directory> <output>
with PYTHONDONTWRITEBYTECODE=1. The modules of crypto\\v2 and tools\\run_chat_ui.py are imported
unchanged; nothing is written next to them. No network, no Tor. On Windows the SID checks use a
REAL local named pipe (random name); on other systems those records are not produced.

Determinism: the output is the same bytes on every run. The real current-user SID is never written
(only decisions); the SIDs in records are FIXED SYNTHETIC ones:
  SID_A = S-1-5-21-1-2-3-1001, SID_B = S-1-5-21-1-2-3-1002.

Format: as py_onion_233.json: a JSON array of flat objects, one field per line, fields always in
FIELDS order (id, kind, a..h). Every value of a..h is null or a string of lowercase hex of the
UTF-8 bytes of a text (numbers and flags are decimal texts, "1"/"0" for booleans); id and kind
are plain ASCII. Records, by `kind`:

  const     a=name, b=value (decimal or text)
  errtext   a=module, b=function, c=kind of call ("LocalIPCError" | "win_error" | "unavailable" |
            "CoreError" | "code"), d=the text literal exactly as in the source (a format string
            keeps its %s / %d)
  role      a=role name, b=check_role outcome "ok" | error text, c=env variable name,
            d=allowed_sids_from_env with that variable unset -> "none"
  sids_env  a=value of MYRTANA_SIDS_WINDOW, b=outcome "list:<sids joined by ,>" | "none" | error text
  sids_chk  a=case, b=outcome "ok" | error text   (local_ipc.check_sids)
  unavail   a=platform label passed to open_listener/connect_client, b=function, c=error text
  forbidden a=role of the peer | null (no role), b=peer sid | null, c=env MYRTANA_SIDS_WINDOW | null,
            d=decision of core_entry._peer_is_window "1"/"0", e=dispatcher reply of a window-only
            command (the JSON text), f=reply when the peer is None
            (rows with a="peer_of:<case>": b=peer_of sid | null, d=peer_of role | null, e=repr(Peer))
  dispatch  a=request bytes (hex of the text), b=reply (JSON text)   (core_ipc.Dispatcher)
  busy      a=CALL_TIMEOUT_S (run_chat_ui), b=ERR_CORE_BUSY text, c=EXIT_FAILED
  peer_pipe a=case, b=outcome "connected" | error text, c=server_pid equals own pid "1"/"0" | null
            (REAL named pipe, Windows only; the pipe is created by this process, so the server SID
            equals the current user: allowed list = [own SID] -> connected, [SID_A] -> refusal)
  pipe_acc  a=case, b=outcome "accepted" | "refused (no connection returned)" ; the listener of
            allowed_sids [SID_A] must not return a connection to the current user, checked by the
            client: connect with the right server list works, accept() does not return (timeout 1 s)
"""
import ast
import json
import os
import sys
import threading

V2 = sys.argv[1]
TOOLS = sys.argv[2]
OUT = sys.argv[3]
sys.path.insert(0, V2)
sys.path.insert(0, TOOLS)

import core_client  # noqa: E402
import core_entry  # noqa: E402
import core_ipc  # noqa: E402
import local_ipc as li  # noqa: E402
import run_chat_ui  # noqa: E402

if sys.platform == "win32":
    import local_ipc_win as lw  # noqa: E402
else:
    lw = None

FIELDS = ["id", "kind", "a", "b", "c", "d", "e", "f", "g", "h"]
SID_A = "S-1-5-21-1-2-3-1001"
SID_B = "S-1-5-21-1-2-3-1002"
ENV_WINDOW = li.SIDS_ENV_PREFIX + "WINDOW"

records = []
counts = {}


def hx(v):
    if v is None:
        return None
    if isinstance(v, bool):
        v = "1" if v else "0"
    if isinstance(v, float):
        v = repr(v)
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


def err_text(fn, *a, **k):
    try:
        fn(*a, **k)
    except Exception as e:  # noqa: BLE001
        return str(e)
    return "ok"


class _Env:
    def __init__(self, value):
        self.value = value

    def __enter__(self):
        self.old = os.environ.get(ENV_WINDOW)
        if self.value is None:
            os.environ.pop(ENV_WINDOW, None)
        else:
            os.environ[ENV_WINDOW] = self.value

    def __exit__(self, *x):
        if self.old is None:
            os.environ.pop(ENV_WINDOW, None)
        else:
            os.environ[ENV_WINDOW] = self.old


# ---- const ----
consts = [
    ("ROLE_WINDOW", li.ROLE_WINDOW), ("ROLE_CORE", li.ROLE_CORE), ("ROLE_CHANNEL", li.ROLE_CHANNEL),
    ("ROLES", ",".join(li.ROLES)), ("SIDS_ENV_PREFIX", li.SIDS_ENV_PREFIX),
    ("NOT_IMPLEMENTED_TEXT", li.NOT_IMPLEMENTED_TEXT),
    ("MAX_REQUEST", core_ipc.MAX_REQUEST),
    ("CORE_IPC_IDLE_TIMEOUT_S", core_ipc.CORE_IPC_IDLE_TIMEOUT_S),
    ("CORE_IPC_MAX_WAITING", core_ipc.CORE_IPC_MAX_WAITING),
    ("CORE_IPC_ABORT_RETRY_S", core_ipc.CORE_IPC_ABORT_RETRY_S),
    ("CORE_IPC_WATCH_PERIOD_S", core_ipc.CORE_IPC_WATCH_PERIOD_S),
    ("DEFAULT_PIPE", core_client.DEFAULT_PIPE),
    ("CALL_TIMEOUT_S", run_chat_ui.CALL_TIMEOUT_S),
    ("EXIT_OK", run_chat_ui.EXIT_OK), ("EXIT_FAILED", run_chat_ui.EXIT_FAILED),
    ("EXIT_ARGS", run_chat_ui.EXIT_ARGS),
]
if lw is not None:
    for n in ("PIPE_PREFIX", "MAX_MESSAGE", "BUF_SIZE", "PIPE_UNLIMITED_INSTANCES",
              "PIPE_REJECT_REMOTE_CLIENTS", "PIPE_TYPE_BYTE", "PIPE_READMODE_BYTE", "PIPE_WAIT",
              "FILE_FLAG_FIRST_PIPE_INSTANCE", "SECURITY_IDENTIFICATION", "ERROR_BROKEN_PIPE",
              "ERROR_PIPE_CONNECTED"):
        consts.append(("win." + n, getattr(lw, n)))
    consts.append(("win.NAME_RE", lw.NAME_RE.pattern))
    consts.append(("win.HDR", lw._HDR.format))
for n, v in consts:
    rec("const", n, v)

# ---- errtext: every literal text of the channel modules, in source order ----
CALLS = {"LocalIPCError": "LocalIPCError", "_win_error": "win_error", "_unavailable": "unavailable",
         "CoreError": "CoreError"}


def _name(f):
    if isinstance(f, ast.Name):
        return f.id
    if isinstance(f, ast.Attribute):
        return f.attr
    return None


def _lit(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        return _lit(node.left)
    return None


def _collect(modname, path):
    t = ast.parse(open(path, encoding="utf-8").read())
    out = []

    def visit(node, fn):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            fn = node.name
        if isinstance(node, ast.Call):
            k = CALLS.get(_name(node.func))
            if k and node.args:
                txt = _lit(node.args[0])
                if txt is not None:
                    out.append((modname, fn or "<module>", k, txt))
                    if k == "unavailable" and len(node.args) > 1:
                        d = _lit(node.args[1])
                        if d is not None:
                            out.append((modname, fn or "<module>", "unavailable_detail", d))
        for ch in ast.iter_child_nodes(node):
            visit(ch, fn)
    visit(t, None)
    return out


for mod in ("local_ipc", "local_ipc_win", "core_ipc", "core_client", "core_entry"):
    items = _collect(mod, os.path.join(V2, mod + ".py"))
    if mod == "core_entry":
        items = [i for i in items if i[3] == "FORBIDDEN_ROLE"]
    for m, f, k, txt in items:
        rec("errtext", m, f, k, txt)
# response codes of the dispatcher
for code in ("BAD_REQUEST", "UNKNOWN_CMD", "BAD_ARG", "INTERNAL", "FORBIDDEN_ROLE"):
    rec("errtext", "core_ipc", "Dispatcher.handle", "code", code)
rec("errtext", "run_chat_ui", "<module>", "ERR_CORE_BUSY", run_chat_ui.ERR_CORE_BUSY)

# ---- role ----
for r in ("window", "core", "channel", "", "Window", "WINDOW", "admin", "window ", "core\n"):
    with _Env(None):
        rec("role", r, err_text(li.check_role, r),
            li.SIDS_ENV_PREFIX + r.upper() if r in li.ROLES else None,
            "none" if r in li.ROLES and li.allowed_sids_from_env(r, {}) is None else None)

# ---- sids_env ----
for v in (None, "", "  ", ",", " , ,", SID_A, SID_A + "," + SID_B, " " + SID_A + " , " + SID_B + " ",
          "S-1-5", "S-1-", "x", "s-1-5-21", SID_A + ",bad", "S-2-5-21"):
    env = {} if v is None else {ENV_WINDOW: v}
    try:
        res = li.allowed_sids_from_env("window", env)
        out = "none" if res is None else "list:" + ",".join(res)
    except li.LocalIPCError as e:
        out = str(e)
    rec("sids_env", v, out)

# ---- sids_chk ----
for case, v in (("empty_list", []), ("none", None), ("str", SID_A), ("bytes", SID_A.encode()),
                ("list_ok", [SID_A]), ("tuple_ok", (SID_A, SID_B)), ("set_ok", {SID_A}),
                ("int_item", [5]), ("bad_item", ["nope"]), ("dict", {SID_A: 1}),
                ("generator", iter([SID_A]))):
    rec("sids_chk", case, err_text(li.check_sids, v))

# ---- unavail ----
for p in ("linux", "linux2", "darwin", "freebsd", "sunos5", "cygwin", "aix"):
    rec("unavail", p, "open_listener", err_text(li.open_listener, "n", "core", platform=p))
    rec("unavail", p, "connect_client", err_text(li.connect_client, "n", "core", platform=p))
rec("unavail", "linux", "open_listener(bad role)", err_text(li.open_listener, "n", "x", platform="linux"))
rec("unavail", "win32", "connect_client(bad role)", err_text(li.connect_client, "n", "x", platform="win32"))
rec("unavail", "win32", "connect_client(bad sids)",
    err_text(li.connect_client, "n", "core", platform="win32", allowed_server_sids=[]))
rec("unavail", "win32", "open_listener(bad sids)",
    err_text(li.open_listener, "n", "core", platform="win32", allowed_sids=["x"]))
if lw is not None:
    rec("unavail", "win32", "connect(bad name)", err_text(lw.connect, "bad name!"))
    rec("unavail", "win32", "listener(bad name)", err_text(lw.WindowsPipeListener, "a/b"))
    rec("unavail", "win32", "connect(empty name)", err_text(lw.connect, ""))
    rec("unavail", "win32", "connect(long name)", err_text(lw.connect, "a" * 129))

# ---- forbidden / window-role decision ----
handler = core_entry._window_only(lambda: {"v": 1})
disp = core_ipc.Dispatcher({"w": handler, "ping": lambda: {"pong": True}})
cases = [
    ("window", None, None), ("core", None, None), ("channel", None, None), ("admin", None, None),
    ("", None, None), (None, None, None),
    ("window", SID_B, None),                    # a role present wins over the SID
    ("core", SID_A, SID_A),
    (None, SID_A, SID_A), (None, SID_B, SID_A), (None, SID_A, SID_A + "," + SID_B),
    (None, SID_B, SID_A + "," + SID_B), (None, "", SID_A), (None, SID_A, "garbage"),
    (None, SID_A, ""), (None, SID_A, ","),
]
for role, sid, env in cases:
    peer = core_ipc.Peer(role=role, peer_sid=sid)
    with _Env(env):
        dec = core_entry._peer_is_window(peer)
        rep = disp.handle(core_ipc.encode({"cmd": "w"}), peer=peer).decode("utf-8")
        rep0 = disp.handle(core_ipc.encode({"cmd": "w"}), peer=None).decode("utf-8")
    rec("forbidden", role, sid, env, dec, rep, rep0)
# peer_of with different connection objects
class _C1:
    role = "window"
    def peer_sid(self): return SID_A
class _C2:
    def role(self): return "core"
    peer_sid = SID_B
class _C3:
    role = 5
    def peer_sid(self): raise RuntimeError("x")
class _C4: pass
for n, c in (("attr_role_method_sid", _C1()), ("method_role_attr_sid", _C2()),
             ("bad_role_failing_sid", _C3()), ("empty", _C4())):
    p = core_ipc.peer_of(c)
    rec("forbidden", "peer_of:" + n, p.peer_sid, None, p.role, repr(p), None)

# ---- dispatch ----
d2 = core_ipc.Dispatcher({
    "ping": lambda: {"pong": True},
    "arg": lambda x: {"x": x},
    "coreerr": lambda: (_ for _ in ()).throw(core_ipc.CoreError("SOME_CODE")),
    "boom": lambda: 1 / 0,
    "big": lambda: {"s": "a" * core_ipc.MAX_REQUEST},
    "none": lambda: None,
})
for req in (b'{"cmd":"ping"}', b'{"cmd":"ping","extra":1}', b'{"cmd":"arg","x":"\xd0\x94"}',
            b'{"cmd":"arg"}', b'{"cmd":"coreerr"}', b'{"cmd":"boom"}', b'{"cmd":"big"}',
            b'{"cmd":"none"}', b'{"cmd":"nope"}', b'{"cmd":5}', b'{}', b'[]', b'not json',
            b'\xff\xfe', b'"str"', b'{"cmd":"ping","cmd2":0}', b'{"cmd":"w","peer":1}',
            b'x' * (core_ipc.MAX_REQUEST + 1)):
    rec("dispatch", req[:200] if len(req) < 1000 else b"x*%d" % len(req),
        d2.handle(req).decode("utf-8"))
rec("dispatch", b"encode-over-limit", err_text(core_ipc.encode, {"s": "a" * core_ipc.MAX_REQUEST}))
rec("dispatch", b"decode-over-limit", err_text(core_ipc.decode, b"x" * (core_ipc.MAX_REQUEST + 1)))
rec("dispatch", b"client-notconnected", err_text(core_client.CoreClient("p").call, "ping"))

# ---- busy ----
rec("busy", run_chat_ui.CALL_TIMEOUT_S, run_chat_ui.ERR_CORE_BUSY, run_chat_ui.EXIT_FAILED)

# ---- real named pipe (Windows) ----
if lw is not None:
    me = lw.current_user_sid()
    name = "myrt-gen236-" + os.urandom(6).hex()
    lst = lw.WindowsPipeListener(name)
    got = {}

    def run():
        try:
            got["conn"] = lst.accept()
        except Exception as e:  # noqa: BLE001
            got["err"] = e
    t = threading.Thread(target=run, daemon=True)
    t.start()
    try:
        cl = lw.connect(name, timeout_ms=10000)
        rec("peer_pipe", "same_user_default", "connected", cl.server_pid() == os.getpid())
        cl.close()
        t.join(10)
        srv = got.get("conn")
        rec("peer_pipe", "server_end_peer_sid_is_current_user",
            "same" if srv is not None and srv.peer_sid() == me else "different", None)
        if srv is not None:
            srv.close()
        for case, sids in (("allowed_own", [me]), ("allowed_own_and_other", [SID_A, me]),
                           ("allowed_other_only", [SID_A]), ("allowed_two_others", [SID_A, SID_B])):
            got.clear()
            t = threading.Thread(target=run, daemon=True)
            t.start()
            try:
                c = lw.connect(name, timeout_ms=10000, allowed_server_sids=sids)
                out = "connected"
                pid_ok = c.server_pid() == os.getpid()
                c.close()
            except li.LocalIPCError as e:
                out = str(e)
                pid_ok = None
            t.join(10)
            if got.get("conn") is not None:
                got["conn"].close()
            rec("peer_pipe", case, out, pid_ok)
    finally:
        lst.close()
        t.join(10)
    # listener restricted to a foreign SID: the current user is refused (accept returns nothing)
    name2 = "myrt-gen236-" + os.urandom(6).hex()
    lst2 = lw.WindowsPipeListener(name2, allowed_sids=[SID_A])
    got2 = {}

    def run2():
        try:
            got2["conn"] = lst2.accept()
        except Exception as e:  # noqa: BLE001
            got2["err"] = e
    t2 = threading.Thread(target=run2, daemon=True)
    t2.start()
    try:
        try:
            c = lw.connect(name2, timeout_ms=10000)
            c.close()
            cres = "client connected (pipe level)"
        except li.LocalIPCError as e:
            cres = str(e)
        t2.join(1.0)
        rec("pipe_acc", "listener_foreign_sid_only",
            "accepted" if "conn" in got2 else "refused (no connection returned)", cres)
    finally:
        lst2.close()
        t2.join(10)
        if got2.get("conn") is not None:
            got2["conn"].close()

lines = ["["]
for i, r in enumerate(records):
    lines.append("  {")
    for j, f in enumerate(FIELDS):
        v = r[f]
        lines.append('    %s: %s%s' % (json.dumps(f), "null" if v is None else json.dumps(v),
                                       "," if j < len(FIELDS) - 1 else ""))
    lines.append("  }" + ("," if i < len(records) - 1 else ""))
lines.append("]")
with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
    fh.write("\n".join(lines) + "\n")
print("records:", len(records), dict(sorted(counts.items())))
