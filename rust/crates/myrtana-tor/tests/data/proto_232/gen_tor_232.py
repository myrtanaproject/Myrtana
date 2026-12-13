"""Generator of py_ref_232.json (task 232, stages 6.1-6.2 of the Rust port): the Python reference of
the Tor control and the Tor bridges of format 2.

Run (from any directory):
  python -B -I gen_tor_232.py <crypto\\v2 directory> <output>
with PYTHONDONTWRITEBYTECODE=1. The modules `tor_control.py` and `tor_bridges.py` of crypto\\v2 are
imported unchanged; nothing is written next to them. The output is deterministic (no clock, no
random, no temporary path inside): running it twice gives the same bytes.

The SAFECOOKIE exchange is run through the REAL stem 1.8 `Controller` and the REAL
`tor_control.authenticate_safecookie` over a fake control port on 127.0.0.1 (a thread); only
`os.urandom` is fixed to give the client nonce. The ADD_ONION replies are parsed by the real stem
`ControlMessage` and `tor_control.parse_add_onion_response`. The data are synthetic: the cookie,
the nonces, the key and the bridges are made up (documentation addresses 192.0.2.0/24 and
198.51.100.0/24), no real cookie, key, address or personal path.

Format: a JSON array of flat objects, one field per line, fields always in FIELDS order. Every
value is `null` or a string of lowercase hex (UTF-8 bytes of a text, or raw bytes); the id and
the kind are plain ASCII. Records, by `kind` (a..h):

  text      a=text   every fixed text of a `TorError("...")` literal of tor_control.py
  vparse    a=input text, b=version "A,B,C,D" | null, c=error text | null, d=version_ok "1"|"0"|null
  vok       a=version "A,B,C,D", b=version_ok "1"|"0"
  find      a=name, b=files (",", a trailing "/" is a directory), c=PATH template, d=PATHEXT | null,
            e=platform, f=expected path relative to the base | null
            (templates: "{B}" base dir, "{R}" base dir without the drive, "|" the PATH separator)
  torpath   a=MYRTANA_TOR_PATH template | null, b=PATH template, c=files, d=PATHEXT | null,
            e=expected path relative to the base | null, f=error text | null
  kdf       a=cookie, b=client nonce, c=server nonce, d=server hash, e=client hash,
            f=AUTHCHALLENGE command, g=AUTHENTICATE command
  cookie    a=cookie file bytes | null (no file), b=client nonce, c=server nonce, d=reply 1 bytes |
            null, e=reply 2 bytes | null, f=outcome ("OK" or the error text, "EXC:<class>" if
            Python lets a non-TorError exception out), g=the command lines the port received
  pow       a=enabled "1"|"0"|null, b=rate | null, c=burst | null, d=args joined by " " | null,
            e=error text | null
  build     a=key, b=ports "v=target;...", c=pow args joined by " " | null (the default),
            d=command | null, e=error text | null
  addonion  a=reply bytes, b=service id | null, c=private key "type:key" | null, d=error text | null
  bridges   a=raw value, b=lines joined by "\\n" | null, c=error text | null
  scrub     a=text, b=bridge lines joined by "\\n" | null, c=scrubbed text
  bcfg      a=MYRTANA_BRIDGES value | null, b=MYRTANA_OBFS4_PATH template | null, c=files,
            d=torrc text | null, e=cwd relative to the base | null, f=error text | null,
            g=count
  torrcdir  a=path template, b=result template | null, c=error text | null
"""
import ast
import hashlib
import hmac
import os
import re
import shutil
import socket
import sys
import tempfile
import threading
import unittest.mock as mock

V2 = sys.argv[1]
OUT = sys.argv[2]
sys.path.insert(0, V2)

import stem.connection  # noqa: E402,F401
import stem.response  # noqa: E402
from stem.control import Controller  # noqa: E402

import tor_bridges as tb  # noqa: E402
import tor_control as tc  # noqa: E402

FIELDS = ["id", "kind", "a", "b", "c", "d", "e", "f", "g", "h"]
RECORDS = []
SEEN = set()


def h(x):
    if x is None:
        return None
    if isinstance(x, str):
        x = x.encode("utf-8")
    return bytes(x).hex()


def add(rid, kind, **kw):
    assert rid not in SEEN, rid
    SEEN.add(rid)
    r = {"id": rid, "kind": kind}
    for f in FIELDS[2:]:
        r[f] = h(kw.pop(f, None))
    assert not kw, kw
    RECORDS.append(r)


# ---------------------------------------------------------------------------------- texts
src = open(os.path.join(V2, "tor_control.py"), encoding="utf-8").read()
texts = []
for node in ast.walk(ast.parse(src)):
    if (isinstance(node, ast.Call) and getattr(node.func, "id", None) == "TorError"
            and len(node.args) == 1 and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)):
        texts.append((node.lineno, node.args[0].value))
for n, (_, t) in enumerate(sorted(set(texts))):
    add("text-%02d" % n, "text", a=t)
assert "Tor version is below the minimum 0.4.9.16" in [t for _, t in texts]

# ---------------------------------------------------------------------------------- version
VERSION_TEXTS = [
    ("plain", "Tor version 0.4.9.16 (git-abcdef0123456789)."),
    ("exact-min", "Tor version 0.4.9.16"),
    ("below-patch", "Tor version 0.4.9.15."),
    ("above-patch", "Tor version 0.4.9.17."),
    ("below-minor", "Tor version 0.4.8.99."),
    ("above-minor", "Tor version 0.4.10.0."),
    ("above-major", "Tor version 1.0.0.0"),
    ("multiline-first-wins", "Tor version 0.4.8.1.\nTor is running on Windows with Libevent 2.1.12.\n"
                             "Tor version 0.4.9.20"),
    ("later-match", "Tor version 1.2.3 and Tor version 5.6.7.8"),
    ("three-parts", "Tor version 0.4.9"),
    ("three-parts-dot", "Tor version 0.4.9."),
    ("lowercase", "tor version 0.4.9.16"),
    ("two-spaces", "Tor version  0.4.9.16"),
    ("suffix-dev", "Tor version 0.4.9.16-dev (git-0123456789abcdef)"),
    ("five-parts", "Tor version 0.4.9.16.1"),
    ("letter", "Tor version 0.4.9.x"),
    ("empty", ""),
    ("prefix-glued", "xTor version 1.2.3.4"),
    ("leading-zeros", "Tor version 00.04.09.016"),
    ("space-in-number", "Tor version 0.4.9. 16"),
    ("only-prefix", "Tor version "),
    ("newline-in-number", "Tor version 0.4.9.\n16"),
    ("large-minor", "Tor version 0.4.9.4294967296"),
]
for rid, text in VERSION_TEXTS:
    try:
        v = tc.parse_version(text)
        add("vparse-" + rid, "vparse", a=text, b=",".join(map(str, v)),
            d="1" if tc.version_ok(v) else "0")
    except tc.TorError as e:
        add("vparse-" + rid, "vparse", a=text, c=str(e))
for t in [(0, 4, 9, 15), (0, 4, 9, 16), (0, 4, 9, 17), (0, 4, 8, 99), (0, 4, 10, 0), (0, 5, 0, 0),
          (1, 0, 0, 0), (0, 0, 0, 0), (0, 3, 99, 99), (0, 4, 9, 0), (0, 4, 9, 4294967295)]:
    add("vok-" + "-".join(map(str, t)), "vok", a=",".join(map(str, t)),
        b="1" if tc.version_ok(t) else "0")

# ---------------------------------------------------------------------------------- find / tor_path
SYS_PATHSEP = os.pathsep


class Tree:
    """A temporary base directory with the given files (",": a trailing "/" makes a directory)."""

    def __init__(self, files):
        self.base = tempfile.mkdtemp(prefix="myrt-232-")
        os.makedirs(os.path.join(self.base, "cwd"))
        for rel in files:
            p = os.path.join(self.base, *rel.split("/"))
            if rel.endswith("/"):
                os.makedirs(p, exist_ok=True)
            else:
                os.makedirs(os.path.dirname(p), exist_ok=True)
                with open(p, "wb") as f:
                    f.write(b"not a real tor")

    def sub(self, tpl):
        if tpl is None:
            return None
        return (tpl.replace("{B}", self.base).replace("{R}", self.base[2:])
                .replace("|", SYS_PATHSEP))

    def rel(self, full):
        if full is None:
            return None
        full = os.path.normcase(os.path.normpath(full))
        base = os.path.normcase(os.path.normpath(self.base))
        assert full.startswith(base + os.sep), full
        return full[len(base) + 1:].replace("\\", "/")

    def close(self):
        shutil.rmtree(self.base, True)


def split_files(files):
    return [f for f in files.split(",") if f] if files else []


FIND = [
    # id, name, files, PATH, PATHEXT, platform
    ("abs-default-pathext", "tor", "bin/tor.exe", "{B}\\bin", None, "win32"),
    ("abs-pathext-com-exe", "tor", "bin/tor.exe", "{B}\\bin", ".COM;.EXE", "win32"),
    ("bat-by-default", "tor", "bin/tor.bat", "{B}\\bin", None, "win32"),
    ("exe-before-cmd", "tor", "bin/tor.cmd,bin/tor.exe", "{B}\\bin", None, "win32"),
    ("cmd-first-by-pathext", "tor", "bin/tor.cmd,bin/tor.exe", "{B}\\bin", ".CMD;.EXE", "win32"),
    ("pathext-empty-is-default", "tor", "bin/tor.exe", "{B}\\bin", "", "win32"),
    ("pathext-lowercase", "tor", "bin/tor.exe", "{B}\\bin", ".exe", "win32"),
    ("pathext-stray-semicolons", "tor", "bin/tor.exe", "{B}\\bin", ";;.EXE;", "win32"),
    ("pathext-no-match", "tor", "bin/tor.exe", "{B}\\bin", ".COM;.BAT", "win32"),
    ("name-with-ext-in-pathext", "tor.exe", "bin/tor.exe", "{B}\\bin", ".EXE", "win32"),
    ("name-with-ext-upper", "TOR.EXE", "bin/tor.exe", "{B}\\bin", ".exe", "win32"),
    ("name-with-ext-not-in-pathext", "tor.exe", "bin/tor.exe", "{B}\\bin", ".COM", "win32"),
    ("name-with-ext-default", "tor.exe", "bin/tor.exe", "{B}\\bin", None, "win32"),
    ("name-with-backslash", "bin\\tor", "bin/tor.exe", "{B}", None, "win32"),
    ("name-with-dot-slash", "./tor", "bin/tor.exe", "{B}\\bin", None, "win32"),
    ("name-with-drive", "C:tor", "bin/tor.exe", "{B}\\bin", None, "win32"),
    ("quoted-entry", "tor", "bin/tor.exe", '"{B}\\bin"', None, "win32"),
    ("quoted-entry-spaces-outside", "tor", "bin/tor.exe", ' "{B}\\bin" ', None, "win32"),
    ("quoted-entry-spaces-inside", "tor", "bin/tor.exe", '" {B}\\bin "', None, "win32"),
    ("spaces-around-entry", "tor", "bin/tor.exe", "  {B}\\bin  ", None, "win32"),
    ("tab-around-entry", "tor", "bin/tor.exe", "\t{B}\\bin\t", None, "win32"),
    ("first-entry-wins", "tor", "bin1/tor.exe,bin2/tor.exe", "{B}\\bin2|{B}\\bin1", None, "win32"),
    ("skip-missing-directory", "tor", "bin/tor.exe", "{B}\\nodir|{B}\\bin", None, "win32"),
    ("relative-entries-skipped", "tor", "cwd/tor.exe", ".|bin||..\\cwd|cwd", None, "win32"),
    ("current-dir-not-chosen", "tor", "cwd/tor.exe", "{B}\\bin", None, "win32"),
    ("relative-then-absolute", "tor", "bin/tor.exe,cwd/tor.exe", ".|{B}\\bin", None, "win32"),
    ("drive-relative-entry", "tor", "bin/tor.exe", "C:bin", None, "win32"),
    ("rooted-without-drive", "tor", "bin/tor.exe", "{R}\\bin", None, "win32"),
    ("forward-slashes-entry", "tor", "bin/tor.exe", "{B}/bin", None, "win32"),
    ("trailing-backslash-entry", "tor", "bin/tor.exe", "{B}\\bin\\", None, "win32"),
    ("directory-not-file", "tor", "bin/tor.exe/", "{B}\\bin", None, "win32"),
    ("path-empty", "tor", "bin/tor.exe", "", None, "win32"),
    ("path-unset", "tor", "bin/tor.exe", None, None, "win32"),
    ("other-platform-bare-name", "tor", "bin/tor", "{B}\\bin", ".EXE", "linux"),
    ("other-platform-exe-not-tried", "tor", "bin/tor.exe", "{B}\\bin", ".EXE", "linux"),
    ("other-platform-name-with-ext", "tor.exe", "bin/tor.exe", "{B}\\bin", None, "linux"),
    ("other-platform-relative-skipped", "tor", "cwd/tor", ".|cwd", None, "linux"),
]
for rid, name, files, path, pathext, plat in FIND:
    t = Tree(split_files(files))
    try:
        old = os.getcwd()
        os.chdir(os.path.join(t.base, "cwd"))
        try:
            env = {}
            if path is not None:
                env["PATH"] = t.sub(path)
            if pathext is not None:
                env["PATHEXT"] = pathext
            got = tc.find_in_path(name, env, platform=plat)
        finally:
            os.chdir(old)
        add("find-" + rid, "find", a=name, b=files, c=path, d=pathext, e=plat, f=t.rel(got))
    finally:
        t.close()

TORPATH = [
    # id, MYRTANA_TOR_PATH, PATH, files, PATHEXT
    ("env-missing-file", "{B}\\nodir\\tor.exe", "{B}\\bin", "bin/tor.exe", None),
    ("env-existing-file", "{B}\\own\\mytor.exe", "{B}\\bin", "own/mytor.exe,bin/tor.exe", None),
    ("env-spaces-stripped", "  {B}\\own\\mytor.exe  ", "{B}\\bin", "own/mytor.exe", None),
    ("env-quoted-not-stripped", '"{B}\\own\\mytor.exe"', "{B}\\bin", "own/mytor.exe", None),
    ("env-directory", "{B}\\own", "{B}\\bin", "own/x.exe,bin/tor.exe", None),
    ("env-only-spaces-falls-back", "   ", "{B}\\bin", "bin/tor.exe", None),
    ("env-empty-falls-back", "", "{B}\\bin", "bin/tor.exe", None),
    ("env-unset-falls-back", None, "{B}\\bin", "bin/tor.exe", None),
    ("env-missing-wins-over-path", "{B}\\nodir\\tor.exe", "{B}\\bin", "bin/tor.exe", ".EXE"),
    ("path-only-cwd-not-found", None, "{B}\\bin", "cwd/tor.exe", None),
    ("path-empty-not-found", None, "", "bin/tor.exe", None),
    ("path-bat", None, "{B}\\bin", "bin/tor.bat", None),
]
for rid, envtor, path, files, pathext in TORPATH:
    t = Tree(split_files(files))
    try:
        old = os.getcwd()
        os.chdir(os.path.join(t.base, "cwd"))
        env = {"PATH": t.sub(path)}
        if pathext is not None:
            env["PATHEXT"] = pathext
        if envtor is not None:
            env[tc.ENV_TOR_PATH] = t.sub(envtor)
        got = err = None
        try:
            with mock.patch.dict(os.environ, env, clear=True):
                got = t.rel(tc.tor_path())
        except tc.TorError as e:
            err = str(e)
        finally:
            os.chdir(old)
        add("torpath-" + rid, "torpath", a=envtor, b=path, c=files, d=pathext, e=got, f=err)
    finally:
        t.close()

# ---------------------------------------------------------------------------------- SAFECOOKIE
COOKIE = bytes((i * 7 + 3) % 256 for i in range(32))
CN = bytes(range(32, 64))
SN = bytes(range(64, 96))


def hm(constant, cookie, cn, sn):
    return hmac.new(constant, cookie + cn + sn, hashlib.sha256).digest()


SERVER = b"Tor safe cookie authentication server-to-controller hash"
CLIENT = b"Tor safe cookie authentication controller-to-server hash"
SH = hm(SERVER, COOKIE, CN, SN)
CH = hm(CLIENT, COOKIE, CN, SN)
add("kdf-fixed", "kdf", a=COOKIE, b=CN, c=SN, d=SH, e=CH,
    f="AUTHCHALLENGE SAFECOOKIE " + CN.hex(), g="AUTHENTICATE " + CH.hex())
COOKIE2 = bytes(range(200, 232))
CN2 = bytes(255 - i for i in range(32))
SN2 = bytes([0]) * 32
add("kdf-second", "kdf", a=COOKIE2, b=CN2, c=SN2, d=hm(SERVER, COOKIE2, CN2, SN2),
    e=hm(CLIENT, COOKIE2, CN2, SN2), f="AUTHCHALLENGE SAFECOOKIE " + CN2.hex(),
    g="AUTHENTICATE " + hm(CLIENT, COOKIE2, CN2, SN2).hex())


class FakePort:
    """One connection; the n-th received line is answered with replies[n]; None closes the
    connection; a line after the last reply (stem's own commands after a success) gets 250 OK."""

    def __init__(self, replies):
        self.replies = replies
        self.received = []
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(4)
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
            n = 0
            for raw in f:
                self.received.append(raw.decode("ascii", "replace").rstrip("\r\n"))
                reply = self.replies[n] if n < len(self.replies) else b"250 OK\r\n"
                if reply is None:
                    return
                try:
                    conn.sendall(reply)
                except OSError:
                    return
                n += 1

    def close(self):
        self.srv.close()
        self.thread.join(timeout=5)


REAL_URANDOM = os.urandom


def run_cookie(cookie, cn, replies):
    tmp = tempfile.mkdtemp(prefix="myrt-232-ck-")
    path = os.path.join(tmp, "control_auth_cookie")
    if cookie is not None:
        with open(path, "wb") as f:
            f.write(cookie)
    fake = FakePort(replies)
    ctl = Controller.from_port(address="127.0.0.1", port=fake.port)
    try:
        with mock.patch("os.urandom", lambda n: cn if n == 32 else REAL_URANDOM(n)):
            try:
                tc.authenticate_safecookie(ctl, path, timeout=0.3)
                outcome = "OK"
            except tc.TorError as e:
                outcome = str(e)
            except Exception as e:  # noqa: BLE001 - recorded, see the `cookie` kind
                outcome = "EXC:" + type(e).__name__
    finally:
        try:
            ctl.close()
        except Exception:  # noqa: BLE001
            pass
        fake.close()
        shutil.rmtree(tmp, True)
    return outcome, "\n".join(fake.received[:2])


def ac(sh_hex, sn_hex, head="250 AUTHCHALLENGE", tail=""):
    return ("%s SERVERHASH=%s SERVERNONCE=%s%s\r\n" % (head, sh_hex, sn_hex, tail)).encode()


GOOD1 = ac(SH.hex(), SN.hex())
OK = b"250 OK\r\n"
BADSH = bytes([SH[0] ^ 1]) + SH[1:]
COOKIE_CASES = [
    ("ok", COOKIE, [GOOD1, OK]),
    ("ok-uppercase-hex", COOKIE, [ac(SH.hex().upper(), SN.hex().upper()), OK]),
    ("ok-trailing-token", COOKIE, [ac(SH.hex(), SN.hex(), tail=" EXTRA=1"), OK]),
    ("ok-second-reply-multiline", COOKIE, [GOOD1, b"250-OK\r\n250 OK\r\n"]),
    ("wrong-serverhash", COOKIE, [ac(BADSH.hex(), SN.hex()), OK]),
    ("wrong-servernonce-hmac-mismatch", COOKIE, [ac(SH.hex(), bytes(32).hex()), OK]),
    ("multiline-challenge", COOKIE, [b"250-AUTHCHALLENGE SERVERHASH=" + SH.hex().encode()
                                     + b" SERVERNONCE=" + SN.hex().encode() + b"\r\n250 OK\r\n", OK]),
    ("challenge-515", COOKIE, [b"515 Authentication required.\r\n", OK]),
    ("challenge-510", COOKIE, [b"510 Unrecognized command\r\n", OK]),
    ("challenge-513", COOKIE, [b"513 Invalid base16 client nonce\r\n", OK]),
    ("challenge-wrong-word", COOKIE, [b"250 OK\r\n", OK]),
    ("challenge-no-servernonce", COOKIE, [b"250 AUTHCHALLENGE SERVERHASH=" + SH.hex().encode()
                                          + b"\r\n", OK]),
    ("challenge-swapped-fields", COOKIE, [b"250 AUTHCHALLENGE SERVERNONCE=" + SN.hex().encode()
                                          + b" SERVERHASH=" + SH.hex().encode() + b"\r\n", OK]),
    ("challenge-short-hash", COOKIE, [ac(SH.hex()[:62], SN.hex()), OK]),
    ("challenge-long-nonce", COOKIE, [ac(SH.hex(), SN.hex() + "00"), OK]),
    ("challenge-nonhex-hash", COOKIE, [ac("zz" + SH.hex()[2:], SN.hex()), OK]),
    ("challenge-0x-hash", COOKIE, [ac("0x" + SH.hex()[2:], SN.hex()), OK]),
    ("challenge-minus-hash", COOKIE, [ac("-" + SH.hex()[1:], SN.hex()), OK]),
    ("challenge-lowercase-word", COOKIE, [ac(SH.hex(), SN.hex(), head="250 authchallenge"), OK]),
    ("challenge-empty-content", COOKIE, [b"250 \r\n", OK]),
    ("challenge-closed", COOKIE, [None]),
    ("authenticate-515", COOKIE, [GOOD1, b"515 Authentication failed: Wrong length.\r\n"]),
    ("authenticate-closed", COOKIE, [GOOD1, None]),
    ("authenticate-551", COOKIE, [GOOD1, b"551 Unspecified error\r\n"]),
    ("no-cookie", None, [GOOD1, OK]),
    ("cookie-31-bytes", COOKIE[:31], [GOOD1, OK]),
    ("cookie-33-bytes", COOKIE + b"\x00", [GOOD1, OK]),
    ("cookie-empty", b"", [GOOD1, OK]),
]
for rid, cookie, replies in COOKIE_CASES:
    outcome, got = run_cookie(cookie, CN, replies)
    r2 = replies[1] if len(replies) > 1 else None
    add("cookie-" + rid, "cookie", a=cookie, b=CN, c=SN, d=replies[0], e=r2, f=outcome, g=got)

# ---------------------------------------------------------------------------------- PoW / ADD_ONION
POW = [
    ("defaults", None, None, None),
    ("enabled-explicit", True, None, None),
    ("rate-1", True, 1, 2500),
    ("rate-equals-burst", True, 500, 500),
    ("max-values", True, 4294967295, 4294967295),
    ("rate-too-big", True, 4294967296, 4294967297),
    ("burst-too-big", True, 250, 4294967296),
    ("rate-zero", True, 0, 2500),
    ("rate-negative", True, -1, 2500),
    ("burst-zero", True, 1, 0),
    ("burst-negative", True, 1, -5),
    ("both-bad-rate-first", True, 0, 0),
    ("burst-below-rate", True, 300, 299),
    ("burst-below-rate-default-burst", True, 2501, None),
    ("rate-above-default-burst", True, 5000, None),
    ("disabled", False, None, None),
    ("disabled-ignores-bad-values", False, 0, -1),
    ("disabled-ignores-order", False, 9, 1),
    ("rate-bool", True, True, 2500),
    ("only-burst", True, None, 251),
    ("only-burst-small", True, None, 249),
]
for rid, en, rate, burst in POW:
    try:
        args = tc.pow_add_onion_args(en, rate, burst)
        add("pow-" + rid, "pow", a=None if en is None else ("1" if en else "0"),
            b=None if rate is None else str(rate), c=None if burst is None else str(burst),
            d=" ".join(args))
    except tc.TorError as e:
        add("pow-" + rid, "pow", a=None if en is None else ("1" if en else "0"),
            b=None if rate is None else str(rate), c=None if burst is None else str(burst),
            e=str(e))

KEY = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ejAxMjM0NTY3ODk="
BUILD = [
    ("default", KEY, {80: "127.0.0.1:5000"}, None),
    ("two-ports", KEY, {80: "127.0.0.1:5000", 443: "127.0.0.1:5001"}, None),
    ("pow-disabled", KEY, {80: "127.0.0.1:5000"}, []),
    ("pow-custom", KEY, {1: "127.0.0.1:1"}, ["PoWDefensesEnabled=1", "PoWQueueRate=1",
                                           "PoWQueueBurst=2"]),
    ("max-virtual-port", KEY, {65535: "127.0.0.1:65535"}, None),
    ("ports-empty", KEY, {}, None),
    ("virtual-zero", KEY, {0: "127.0.0.1:5000"}, None),
    ("virtual-65536", KEY, {65536: "127.0.0.1:5000"}, None),
    ("virtual-negative", KEY, {-1: "127.0.0.1:5000"}, None),
    ("virtual-bool", KEY, {True: "127.0.0.1:5000"}, None),
    ("target-empty", KEY, {80: ""}, None),
    ("target-space", KEY, {80: "127.0.0.1:5000 Flags=X"}, None),
    ("target-non-ascii", KEY, {80: "127.0.0.1:50ф"}, None),
    ("target-del", KEY, {80: "127.0.0.1:5\x7f"}, None),
    ("target-newline", KEY, {80: "127.0.0.1:5\n"}, None),
    ("key-empty", "", {80: "127.0.0.1:5000"}, None),
    ("key-space", "AAAA BBBB", {80: "127.0.0.1:5000"}, None),
    ("key-newline", "AAAA\r\nQUIT", {80: "127.0.0.1:5000"}, None),
    ("port-error-before-key-error", "bad key", {0: "127.0.0.1:5000"}, None),
    ("target-error-before-key-error", "bad key", {80: "a b"}, None),
    ("second-port-bad", KEY, {80: "127.0.0.1:5000", 0: "127.0.0.1:1"}, None),
    ("pow-args-not-checked", KEY, {80: "127.0.0.1:5000"}, ["X=1"]),
]
for rid, key, ports, pw in BUILD:
    pstr = ";".join("%s=%s" % (v, t) for v, t in ports.items()) if ports else ""
    cmd = err = None
    try:
        cmd = tc.build_add_onion_command(key, ports, pw)
    except tc.TorError as e:
        err = str(e)
    add("build-" + rid, "build", a=key, b=pstr, c=None if pw is None else " ".join(pw),
        d=cmd, e=err)

SID = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx"  # 56 chars, synthetic
PK = "ED25519-V3:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
ADDONION = [
    ("ok", "250-ServiceID=%s\r\n250 OK\r\n" % SID),
    ("ok-private-key", "250-ServiceID=%s\r\n250-PrivateKey=%s\r\n250 OK\r\n" % (SID, PK)),
    ("ok-client-auth", "250-ServiceID=%s\r\n250-ClientAuth=bob:AAAA\r\n250 OK\r\n" % SID),
    ("ok-client-auth-v3", "250-ServiceID=%s\r\n250-ClientAuthV3=AAAA\r\n250 OK\r\n" % SID),
    ("ok-last-serviceid-wins", "250-ServiceID=first\r\n250-ServiceID=%s\r\n250 OK\r\n" % SID),
    ("ok-extra-lines", "250-ServiceID=%s\r\n250-Unknown=1\r\n250-bare line\r\n250 OK\r\n" % SID),
    ("refused-551", "551 Failed to add the onion service\r\n"),
    ("refused-513", "513 Invalid argument\r\n"),
    ("refused-552", "552-Unrecognized key type\r\n552 More\r\n"),
    ("refused-code-letters", "5xx Something\r\n"),
    ("only-ok", "250 OK\r\n"),
    ("first-line-not-serviceid", "250-Foo=bar\r\n250-ServiceID=%s\r\n250 OK\r\n" % SID),
    ("serviceid-empty", "250-ServiceID=\r\n250 OK\r\n"),
    ("serviceid-last-empty", "250-ServiceID=%s\r\n250-ServiceID=\r\n250 OK\r\n" % SID),
    ("private-key-no-colon", "250-ServiceID=%s\r\n250-PrivateKey=nocolon\r\n250 OK\r\n" % SID),
    ("client-auth-no-colon", "250-ServiceID=%s\r\n250-ClientAuth=nocolon\r\n250 OK\r\n" % SID),
    ("mixed-ok-and-error", "250-ServiceID=%s\r\n551 Boom\r\n" % SID),
    ("serviceid-with-space-suffix", "250-ServiceID=%s extra words\r\n250 OK\r\n" % SID),
    ("data-line", "250+ServiceID=\r\n%s\r\n.\r\n250 OK\r\n" % SID),
]
for rid, text in ADDONION:
    raw = text.encode()
    msg = stem.response.ControlMessage.from_str(text)
    sid = pk = err = None
    try:
        resp = tc.parse_add_onion_response(msg)
        sid = resp.service_id
        if resp.private_key:
            pk = "%s:%s" % (resp.private_key_type, resp.private_key)
    except tc.TorError as e:
        err = str(e)
    add("addonion-" + rid, "addonion", a=raw, b=sid, c=pk, d=err)

# ---------------------------------------------------------------------------------- bridges
FP = "A" * 40
FAKE1 = "obfs4 192.0.2.1:443 %s cert=%s iat-mode=0" % (FP, "A" * 44)
FAKE2 = "obfs4 198.51.100.7:9001 %s cert=%s iat-mode=1" % ("B" * 40, "B" * 44)
BRIDGES = [
    ("separators", "a1 b2;c3 d4\ne5 f6"),
    ("prefix-any-case", "Bridge x1 y2;BRIDGE x3 y4\nbridge x5 y6"),
    ("empty-parts", ";\n\n a1 b2 ;;\r\n"),
    ("empty", ""),
    ("only-separators", ";;\n\r;"),
    ("whitespace-only", "   \t  "),
    ("bad-hash-char", "obfs4 SECRETVAL#c"),
    ("bad-quote", 'obfs4 SECRETVAL"q'),
    ("bad-non-ascii", "obfs4 SECRETVALф"),
    ("bare-prefix", "Bridge"),
    ("bare-prefix-spaces", "Bridge   "),
    ("bare-prefix-lower", "bridge"),
    ("bare-prefix-second-line", "a1 b2;bridge"),
    ("fictional-bridge", "Bridge obfs4 192.0.2.1:443 AAAA cert=AAAA iat-mode=0"),
    ("prefix-glued", "Bridgeobfs4 192.0.2.1:443"),
    ("double-prefix", "Bridge Bridge x1"),
    ("prefix-tab", "Bridge\tx1 y2"),
    ("collapse-spaces", "a1    b2\t\tc3"),
    ("nbsp-collapsed", "a1 b2"),
    ("ideographic-space", "a1　b2"),
    ("error-line-number-third", "a1 b2;c3 d4;e5 ф"),
    ("empty-after-prefix-third", "a1 b2;c3 d4;Bridge"),
    ("control-char", "a1\x01b2"),
    ("vertical-tab-splits", "a1\x0bb2"),
    ("fs-char", "a1\x1cb2"),
    ("del-char", "a1\x7fb2"),
    ("two-fake-bridges", "Bridge %s;%s" % (FAKE1, FAKE2)),
    ("bridge-word-only-prefix-ignored-case", "BrIdGe x1"),
    ("dotted-i-prefix", "brİdge x1"),
]
for rid, raw in BRIDGES:
    try:
        out = tb.parse_bridges(raw)
        add("bridges-" + rid, "bridges", a=raw, b="\n".join(out))
        assert all("\n" not in x for x in out)
        if not out:
            RECORDS[-1]["b"] = h("")
    except tc.TorError as e:
        add("bridges-" + rid, "bridges", a=raw, c=str(e))

LOG = ("conn %s via 192.0.2.1:443 fp %s cert=AAAAAAAAAAAAAAAAAAAA "
       "host abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion "
       "addr 203.0.113.9 end") % (FAKE1, FP)
SCRUB = [
    ("full-with-bridge", LOG, [FAKE1]),
    ("full-without-bridge", LOG, None),
    ("full-empty-list", LOG, []),
    ("parts-of-bridge", "note PARTONE12345 here", ["obfs4 PARTONE12345 short"]),
    ("short-tokens-kept", "a obfs4 short123 and 1234567 and 12345678", ["obfs4 short12 1234567 12345678"]),
    ("token-exactly-8", "x abcdefgh y", ["abcdefgh"]),
    ("token-7", "x abcdefg y", ["abcdefg"]),
    ("unchanged", "Bootstrapped 100% (done): Done", [FAKE1]),
    ("unchanged-no-bridges", "Bootstrapped 100% (done): Done", None),
    ("fingerprint-dollar", "node $" + "0123456789ABCDEF" * 2 + "01234567 up", None),
    ("fingerprint-tilde-name", "node " + "ab" * 20 + "~nick1 up", None),
    ("fingerprint-equals-name", "node $" + "ab" * 20 + "=nick2 up", None),
    ("fingerprint-41-hex", "node " + "a" * 41 + " up", None),
    ("fingerprint-39-hex", "node " + "a" * 39 + " up", None),
    ("fingerprint-in-word", "node x" + "a" * 40 + " up", None),
    ("onion-v3", "a " + SID + ".onion b", None),
    ("onion-upper", "a " + SID.upper() + ".onion b", None),
    ("onion-16", "a abcdefghijklmnop.onion b", None),
    ("onion-15", "a abcdefghijklmno.onion b", None),
    ("onion-57", "a " + SID + "a.onion b", None),
    ("onion-digit-8", "a abcdefghijklmno8.onion b", None),
    ("onion-suffix-glued", "a abcdefghijklmnop.onionx b", None),
    ("cert-iat", "args cert=ZZZZ+/== iat-mode=2 end", None),
    ("cert-glued-word", "xcert=1 mycert=2 cert=3", None),
    ("cert-empty-value", "cert= x", None),
    ("ipv4", "from 198.51.100.7:9001 and 10.0.0.1 and 1.2.3.4.5", None),
    ("ipv4-glued", "x1.2.3.4y 1.2.3.4", None),
    ("ipv4-300", "999.999.999.999 1.2.3", None),
    ("ipv4-port-only-digits", "1.2.3.4:abc 1.2.3.4:80", None),
    ("ipv6", "via [2001:db8::1]:443 and [::1] and [a] and [:]", None),
    ("ipv6-no-port", "via [2001:db8::1] end", None),
    ("order-fp-before-ipv4", "1234567890123456789012345678901234567890 1.2.3.4", None),
    ("multiline", "line1 192.0.2.1\nline2 cert=abc\nline3 ok", None),
    ("non-ascii-text", "фф 192.0.2.1 ф", None),
    ("bridge-token-first-wins", "k obfs4 obfs4xxxx", ["obfs4 obfs4xxxx"]),
    ("bridge-overlap", "AAAAAAAAAA BBBBBBBBBB", ["AAAAAAAAAA", "AAAAAAAAAABBBBBBBBBB"]),
    ("bridge-then-ip", "got 192.0.2.1:443 from 192.0.2.1:443", ["obfs4 192.0.2.1:443"]),
]
for rid, text, br in SCRUB:
    add("scrub-" + rid, "scrub", a=text, b=None if br is None else "\n".join(br),
        c=tb.scrub_log(text, br))
    if br is not None:
        assert all("\n" not in x for x in br)
    if br == []:
        RECORDS[-1]["b"] = h("")

# bridge_config / torrc_dir on a temporary tree. The obfs4 client paths here have no space and
# only ASCII: the Windows 8.3 short name of `_win_short_path` (GetShortPathNameW, not ported to
# Rust) is not reached.
OBFS = "tools/lyrebird.exe"
BCFG = [
    ("no-env", None, None, ""),
    ("empty-bridges", "", "{B}\\tools\\lyrebird.exe", OBFS),
    ("only-obfs-path", None, "{B}\\tools\\lyrebird.exe", OBFS),
    ("no-obfs-path", FAKE1, None, OBFS),
    ("blank-obfs-path", FAKE1, "   ", OBFS),
    ("quoted-obfs-path", FAKE1, '"{B}\\tools\\lyrebird.exe"', OBFS),
    ("spaces-obfs-path", FAKE1, "  {B}\\tools\\lyrebird.exe  ", OBFS),
    ("missing-file", FAKE1, "{B}\\sub\\nolyre.exe", OBFS),
    ("missing-file-trailing-slash", FAKE1, "{B}\\sub\\nolyre.exe\\", OBFS),
    ("obfs-path-directory", FAKE1, "{B}\\tools", OBFS),
    ("ok-one", FAKE1, "{B}\\tools\\lyrebird.exe", OBFS),
    ("ok-two", "Bridge %s;%s" % (FAKE1, FAKE2), "{B}\\tools\\lyrebird.exe", OBFS),
    ("bad-bridge", "obfs4 1.2.3.4:1 #x", "{B}\\tools\\lyrebird.exe", OBFS),
    ("bad-bridge-before-path-check", "obfs4 ф", None, OBFS),
]
for rid, br, op, files in BCFG:
    t = Tree(split_files(files))
    try:
        env = {}
        if br is not None:
            env[tb.ENV_BRIDGES] = br
        if op is not None:
            env[tb.ENV_OBFS4_PATH] = t.sub(op)
        text = cwd = err = None
        count = "0"
        try:
            with mock.patch.dict(os.environ, env, clear=True):
                cfg = tb.bridge_config()
            if cfg is not None:
                text = cfg.text.replace(t.base, "{B}")
                cwd = t.rel(cfg.cwd) if cfg.cwd else None
                count = str(cfg.count)
        except tc.TorError as e:
            err = str(e)
        add("bcfg-" + rid, "bcfg", a=br, b=op, c=files, d=text, e=cwd, f=err, g=count)
    finally:
        t.close()

TORRCDIR = [
    ("ascii", "{B}\\data"),
    ("ascii-space", "{B}\\my data"),
    ("trailing-slash", "{B}\\data\\"),
    ("forward-slashes", "{B}/data"),
    ("hash", "{B}\\a#b"),
    ("quote", '{B}\\a"b'),
    ("non-ascii-missing", "{B}\\тест"),
    ("non-ascii-nested", "{B}\\тест\\x"),
    ("double-space", "{B}\\a  b"),
]
for rid, tpl in TORRCDIR:
    t = Tree([])
    try:
        res = err = None
        try:
            res = tb.torrc_dir(t.sub(tpl))
            res = res.replace(t.base, "{B}")
        except tc.TorError as e:
            err = str(e).replace(t.base, "{B}")
        add("torrcdir-" + rid, "torrcdir", a=tpl, b=res, c=err)
    finally:
        t.close()


# ---------------------------------------------------------------------------------- output
def render(r):
    lines = []
    for f in FIELDS:
        val = r[f]
        if val is None:
            s = "null"
        else:
            assert re.fullmatch(r"[0-9a-z-]*", val), (r["id"], f)
            s = '"%s"' % val
        lines.append('    "%s": %s' % (f, s))
    return "  {\n" + ",\n".join(lines) + "\n  }"


with open(OUT, "w", encoding="ascii", newline="\n") as f:
    f.write("[\n" + ",\n".join(render(r) for r in RECORDS) + "\n]\n")

print("Python %s, stem %s" % (sys.version.split()[0], __import__("stem").__version__))
kinds = {}
for r in RECORDS:
    kinds[r["kind"]] = kinds.get(r["kind"], 0) + 1
print("%d records -> %s" % (len(RECORDS), OUT))
for k, n in sorted(kinds.items()):
    print("  %-9s %d" % (k, n))
for r in RECORDS:
    if r["kind"] == "cookie":
        print("  %s -> %s" % (r["id"], bytes.fromhex(r["f"]).decode()))
