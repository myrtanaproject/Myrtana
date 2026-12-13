"""Generator of py_core_238.json (task 238, stages 8.1-8.2 of the Rust port): the Python reference of
the window commands of the core: node state (open/create/close/restore), own card, card import, the
contacts list, the TOFU queue and the window-role refusal.

Run (from any directory outside crypto\\v2):
  python -B -I gen_core_238.py <crypto\\v2 directory> <output>
with PYTHONDONTWRITEBYTECODE=1. The modules of crypto\\v2 are imported unchanged; nothing is written
next to them. No network, no Tor (fake Tor / SOCKS of test_b2_n2). A temporary directory with random name
holds the stores; its name is never written to the output.

Synthetic profile: the node identity comes from a FIXED SYNTHETIC mnemonic (entropy = bytes 1..16); the
contacts come from seeds = SHA-256("synthetic-238-<n>"). No personal data. Keys, addresses, cards, Safety
Numbers and fingerprints are written ONLY as SHA-256 (lowercase hex of the digest, as a text), never as values.
Random values (mnemonics of create_node, tokens, ids) are never written: only shapes (lengths, counts).
Determinism: the output is the same bytes on every run.

Format: as py_onion_233.json / py_ipc_236.json: a JSON array of flat objects, one field per line, fields
always in FIELDS order (id, kind, a..h). Every value of a..h is null or a string of lowercase hex of the UTF-8
bytes of a text (numbers and flags are decimal texts, "1"/"0" for booleans); id and kind are plain ASCII.
Dispatcher replies are the JSON text exactly as sent by core_ipc.Dispatcher (random token/id replaced by
"<token:32>" / "<id:32>"). Records, by `kind`:

  const     a=name, b=value
  state     a=scenario, b=outcome "ok" | error code | text, c..h = scenario details (see the scenario names:
            node_open flag "1"/"0", reply JSON, counts, sha256 of values)
  card      a=case, b=outcome (decode_card text "ok" | exact ValueError text), c=dispatcher reply of
            card_import_prepare/confirm or details, d..h = details (lengths, sha256)
  contacts  a=case, b=count, c=reply keys, d..h = rows "<sha256(ik)>|<name or <onion>>|<added_at_ms>"
  tofu      a=case, b=reply JSON / outcome, c..h = details
  role      a=command, b=peer label | "table", c=dispatcher reply | window_only flag "1"/"0"
"""
import hashlib
import json
import os
import shutil
import sys
import tempfile
from unittest import mock

V2 = sys.argv[1]
OUT = sys.argv[2]
sys.path.insert(0, V2)

import test_fastsync  # noqa: E402,F401  (as the Python tests: fsync-free SQLite)
import bip39  # noqa: E402
import card as card_mod  # noqa: E402
import core_entry  # noqa: E402
import core_ipc  # noqa: E402
import derive  # noqa: E402
import ed25519_lib  # noqa: E402
import local_ipc  # noqa: E402
import password_policy  # noqa: E402
import test_b2_n2 as n2  # noqa: E402
import ui_texts  # noqa: E402

FIELDS = ["id", "kind", "a", "b", "c", "d", "e", "f", "g", "h"]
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


def sha(v):
    if isinstance(v, str):
        v = v.encode("utf-8")
    return hashlib.sha256(v).hexdigest()


def norm(text):
    """Replace random token / id values of a reply JSON by their shape."""
    d = json.loads(text)
    for k in ("token", "id"):
        if isinstance(d.get(k), str):
            d[k] = "<%s:%d>" % (k, len(d[k]))
    req = d.get("request")
    if isinstance(req, dict) and isinstance(req.get("id"), str):
        req["id"] = "<id:%d>" % len(req["id"])
        req["fingerprint"] = "<sha256:%s>" % sha(req["fingerprint"])
        req["safety_number"] = "<sha256:%s>" % sha(req["safety_number"])
    if isinstance(d.get("safety_number"), str):
        d["safety_number"] = "<sha256:%s>" % sha(d["safety_number"])
    if isinstance(d.get("card"), str):
        d["card"] = "<sha256:%s>" % sha(d["card"])
    if isinstance(d.get("contacts"), list):
        for c in d["contacts"]:
            c["ik"] = "<sha256:%s>" % sha(c["ik"])
    return json.dumps(d, separators=(",", ":"), ensure_ascii=True)


WINDOW = core_ipc.Peer(role=local_ipc.ROLE_WINDOW)
PASSWORD = "password-synthetic-238"
FIXED = bip39.entropy_to_mnemonic(bytes(range(1, 17)))
TMP = tempfile.mkdtemp(prefix="myrt-gen238-")
_n = [0]


class Node:
    def __init__(self, tor_fail=False):
        _n[0] += 1
        self.path = os.path.join(TMP, "n%d.db" % _n[0])
        self.state = core_entry.CoreState()
        if tor_fail:
            def boom(seed):
                raise RuntimeError("x")
            self.state.tor_factory = boom
        else:
            self.state.tor_factory = lambda seed: n2.FakeTor(seed)
        self.state.socks_factory = lambda: n2.FakeSocks()
        self.now = [1_000_000]
        self.state.clock = lambda: self.now[0]
        self.h = core_entry.handlers(self.state)

    def call(self, cmd, peer=WINDOW, raw=None, **args):
        disp = core_ipc.Dispatcher(self.h)
        req = dict(args, cmd=cmd)
        data = raw if raw is not None else json.dumps(req).encode("utf-8")
        with mock.patch.dict(os.environ, {"MYRTANA_STORE_PATH": self.path}):
            return disp.handle(data, peer=peer).decode("utf-8")

    def is_open(self):
        return self.state.node_open()

    def close(self):
        try:
            self.state.close_all()
        except Exception:  # noqa: BLE001
            pass


def code(rep):
    d = json.loads(rep)
    return "ok" if d.get("ok") is True else d.get("code")


# ---- const ----
for n, v in (("MNEMONIC_WORDS", core_entry.MNEMONIC_WORDS), ("MIN_PASSWORD_CHARS", password_policy.MIN_CHARS),
             ("PASSWORD_REJECT_TEXT", password_policy.REJECT_TEXT),
             ("MNEMONIC_WARNING", ui_texts.MNEMONIC_WARNING),
             ("CARD_PREFIX", card_mod.CARD_PREFIX), ("CARD_B32_LEN", card_mod.CARD_B32_LEN),
             ("CARD_CHECKSUM_DOMAIN", card_mod.CARD_CHECKSUM_DOMAIN.decode()),
             ("ERR_CARD", card_mod._ERR_CARD), ("ERR_CARD_IK", card_mod._ERR_CARD_IK),
             ("CARD_IMPORT_MAX", core_entry.CARD_IMPORT_MAX), ("TOKEN_TTL_MS", core_entry.TOKEN_TTL_MS),
             ("TOFU_QUEUE_MAX", core_entry.TOFU_QUEUE_MAX),
             ("TOFU_PENDING_TTL_MS", core_entry.TOFU_PENDING_TTL_MS),
             ("DEFAULT_PIPE", core_entry.DEFAULT_PIPE),
             ("SYNTHETIC_MNEMONIC_ENTROPY", "bytes 1..16 (hex 0102030405060708090a0b0c0d0e0f10)"),
             ("SYNTHETIC_PASSWORD", PASSWORD)):
    rec("const", n, v)

# ---- state: node open / create / close ----
n = Node()
rep = n.call("create_node", password="short")
rec("state", "create_short_password", code(rep), rep, n.is_open(), os.path.exists(n.path))
rep = n.call("create_node", password=5)
rec("state", "create_password_not_str", code(rep), rep)
rep = n.call("create_node", password=PASSWORD)
d = json.loads(rep)
rec("state", "create_ok", code(rep), ",".join(sorted(d)), len(d.get("mnemonic", "").split()),
    d.get("warning") == ui_texts.MNEMONIC_WARNING, n.is_open(), os.path.exists(n.path))
rep = n.call("create_node", password=PASSWORD)
rec("state", "create_while_open", code(rep), rep)
rep = n.call("open_node", password=PASSWORD)
rec("state", "open_while_open", code(rep), rep)
rep = n.call("close_node")
rec("state", "close_open_node", code(rep), rep, n.is_open())
rep = n.call("close_node")
rec("state", "close_closed_node", code(rep), rep)
rep = n.call("create_node", password=PASSWORD)
rec("state", "create_store_exists", code(rep), rep, n.is_open())
rep = n.call("open_node", password="wrong-password-238")
rec("state", "open_wrong_password", code(rep), rep, n.is_open())
rep = n.call("open_node", password=PASSWORD)
rec("state", "open_correct_password", code(rep), rep, n.is_open())
rep = n.call("close_node")
rec("state", "close_after_open", code(rep), rep, n.is_open())
rep = n.call("open_node", password=5)
rec("state", "open_password_not_str", code(rep), rep, n.is_open())
rep = n.call("open_node")
rec("state", "open_missing_password", code(rep), rep)
rep = n.call("open_node", password=PASSWORD, extra=1)
rec("state", "open_extra_arg", code(rep), rep)
rep = n.call("close_node", extra=1)
rec("state", "close_extra_arg", code(rep), rep)
n.close()

n = Node()
rep = n.call("open_node", password=PASSWORD)
rec("state", "open_no_store_file", code(rep), rep, n.is_open())
n.close()

n = Node(tor_fail=True)
n.call("restore_node", password=PASSWORD, mnemonic=FIXED)   # fails: tor factory raises
rep = n.call("restore_node", password=PASSWORD, mnemonic=FIXED)
rec("state", "restore_tor_start_failed", code(rep), rep, n.is_open(), os.path.exists(n.path))
n.close()

# ---- state: restore ----
words = FIXED.split()
wl = bip39.load_wordlist()
bad_sum = None
for w in wl:
    if w == words[-1]:
        continue
    cand = " ".join(words[:-1] + [w])
    try:
        bip39.mnemonic_to_entropy(cand)
    except Exception:  # noqa: BLE001
        bad_sum = cand
        break
cases = [
    ("bad_checksum", bad_sum),
    ("words_11", " ".join(words[:11])),
    ("words_13", " ".join(words + words[:1])),
    ("empty", ""),
    ("spaces_only", "   \t "),
    ("unknown_word", " ".join(words[:-1] + ["zzzzzz"])),
    ("non_latin_word", " ".join(words[:-1] + ["\u0441\u043b\u043e\u0432\u043e"])),
]
for name, m in cases:
    n = Node()
    rep = n.call("restore_node", password=PASSWORD, mnemonic=m)
    rec("state", "restore_" + name, code(rep), rep, n.is_open(), os.path.exists(n.path))
    n.close()
n = Node()
rep = n.call("restore_node", password=PASSWORD, mnemonic=123)
rec("state", "restore_mnemonic_not_str", code(rep), rep)
rep = n.call("restore_node", password=None, mnemonic=FIXED)
rec("state", "restore_password_not_str", code(rep), rep)
rep = n.call("restore_node", password="short", mnemonic=FIXED)
rec("state", "restore_short_password", code(rep), rep, n.is_open(), os.path.exists(n.path))
rep = n.call("restore_node", password=PASSWORD)
rec("state", "restore_missing_mnemonic", code(rep), rep)
n.close()

n = Node()
with open(n.path, "wb") as fh:
    fh.write(b"existing")
rep = n.call("restore_node", password=PASSWORD, mnemonic=FIXED)
rec("state", "restore_store_exists", code(rep), rep, n.is_open(), open(n.path, "rb").read() == b"existing")
n.close()

n = Node()
rep = n.call("restore_node", password=PASSWORD, mnemonic=FIXED)
rec("state", "restore_ok", code(rep), rep, n.is_open(), os.path.exists(n.path))
base_card = json.loads(n.call("own_card"))["card"]
rec("state", "restore_ok_card", sha(base_card), len(base_card))
rep = n.call("restore_node", password=PASSWORD, mnemonic=FIXED)
rec("state", "restore_while_open", code(rep), rep)
n.close()
n2_ = Node()
messy = "  " + "   ".join(w.upper() if i % 2 else w.capitalize() for i, w in enumerate(words)) + " \n\t"
rep = n2_.call("restore_node", password=PASSWORD + "-other", mnemonic=messy)
c2 = json.loads(n2_.call("own_card"))["card"]
rec("state", "restore_normalized_same_identity", code(rep), c2 == base_card, sha(c2))
n2_.close()

# ---- card: own_card ----
n = Node()
rep = n.call("own_card")
rec("card", "own_card_closed", code(rep), rep)
n.call("restore_node", password=PASSWORD, mnemonic=FIXED)
rep = n.call("own_card")
d = json.loads(rep)
onion_pub, ik_pub = card_mod.decode_card(d["card"])
own_ik = ik_pub
rec("card", "own_card", code(rep), ",".join(sorted(d)), d["card"][:8], len(d["card"]), sha(d["card"]),
    sha(card_mod.onion_address_from_pubkey(onion_pub)), sha(ik_pub.hex()), rep == n.call("own_card"))
for lbl in ("core", "other", "empty", "bare", "none"):
    pass

# synthetic contacts
def synth(i):
    ik_seed = hashlib.sha256(b"synthetic-238-ik-%d" % i).digest()
    on_seed = hashlib.sha256(b"synthetic-238-onion-%d" % i).digest()
    ikp = ed25519_lib.public_from_seed(bytearray(ik_seed))
    onp = derive.onion_public_from_seed(bytearray(on_seed))
    return onp, ikp, card_mod.encode_card(onp, ikp)


S = [synth(i) for i in range(1, 8)]


def payload_card(onion_pubkey, ik_pub, checksum=None):
    import base64
    cs = card_mod._checksum(onion_pubkey, ik_pub) if checksum is None else checksum
    body = base64.b32encode(onion_pubkey + ik_pub + cs).decode().rstrip("=")
    return card_mod.CARD_PREFIX + body


good = S[0][2]
ident = bytes([1]) + bytes(31)          # the neutral point: canonical, small order
noncanon = bytes([255]) * 32
good_b = good[len(card_mod.CARD_PREFIX):]
last_idx = good_b[-1]
# canonical form: the last Base32 character carries 2 unused bits: any char with nonzero trailing bits
alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
alt_last = next(c for c in alpha if c != last_idx and alpha.index(c) >> 2 == alpha.index(last_idx) >> 2)
bad_cs = payload_card(S[0][0], S[0][1], checksum=bytes(2) if card_mod._checksum(S[0][0], S[0][1]) != bytes(2)
                      else b"\x01\x01")
decode_cases = [
    ("not_a_string", 5),
    ("none", None),
    ("empty", ""),
    ("no_prefix", good_b),
    ("wrong_prefix", "myrtana1:" + good_b),
    ("body_short", good[:-1]),
    ("body_long", good + "A"),
    ("char_outside_alphabet", good[:-1] + "1"),
    ("padding_chars", good[:-2] + "=="),
    ("trailing_bits_not_zero", good[:-1] + alt_last),
    ("checksum_wrong", bad_cs),
    ("onion_not_canonical", payload_card(noncanon, S[0][1])),
    ("ik_not_canonical", payload_card(S[0][0], noncanon)),
    ("ik_small_order", payload_card(S[0][0], ident)),
    ("ik_small_order_and_onion_bad", payload_card(noncanon, ident)),
    ("lowercase_accepted", good.lower()),
    ("spaces_trimmed_accepted", "  " + good + " \n"),
    ("prefix_case_accepted", "MYRTANA:" + good_b),
]
for name, text in decode_cases:
    try:
        card_mod.decode_card(text)
        out = "ok"
    except ValueError as e:
        out = str(e)
    rep = None
    if out != "ok":
        rep = norm(n.call("card_import_prepare", card=text))
    rec("card", "decode:" + name, out, rep)

# prepare / confirm
rep = n.call("card_import_prepare")
rec("card", "prepare_missing_card", code(rep), rep)
rep = n.call("card_import_prepare", card=5)
rec("card", "prepare_card_not_str", code(rep), rep)
rep = n.call("card_import_prepare", card=good, extra=1)
rec("card", "prepare_extra_arg", code(rep), rep)
rep = n.call("card_import_prepare", card=json.loads(n.call("own_card"))["card"])
rec("card", "prepare_own_card", code(rep), rep)

rep = n.call("card_import_prepare", card=good)
d = json.loads(rep)
sn = d["safety_number"]
shape = "".join("d" if c.isdigit() else c for c in sn)
rec("card", "prepare_ok", code(rep), ",".join(sorted(d)), len(d["token"]), shape, sha(sn),
    sha(sn.replace(" ", "")), norm(rep))
tok = d["token"]
rep = n.call("card_import_confirm", token="0" * 32, display_name="X")
rec("card", "confirm_unknown_token", code(rep), rep)
rep = n.call("card_import_confirm", token=5, display_name="X")
rec("card", "confirm_token_not_str", code(rep), rep)
rep = n.call("card_import_confirm", token=tok, display_name=5)
rec("card", "confirm_name_not_str", code(rep), rep)       # the token is consumed
rep = n.call("card_import_confirm", token=tok, display_name="Contact One")
rec("card", "confirm_token_consumed", code(rep), rep)

rep = n.call("card_import_prepare", card=good)
tok = json.loads(rep)["token"]
n.now[0] += core_entry.TOKEN_TTL_MS - 1
rep = n.call("card_import_confirm", token=tok, display_name="Contact One")
rec("card", "confirm_ok_before_ttl", code(rep), rep)
n.now[0] += 10
rep = n.call("card_import_prepare", card=S[1][2])
tok = json.loads(rep)["token"]
n.now[0] += core_entry.TOKEN_TTL_MS
rep = n.call("card_import_confirm", token=tok, display_name="Late")
rec("card", "confirm_token_expired", code(rep), rep)
rep = n.call("card_import_confirm", token=tok, display_name="Late")
rec("card", "confirm_expired_token_removed", code(rep), rep)

rep = n.call("card_import_prepare", card=good)
rec("card", "prepare_contact_exists", code(rep), rep)
pm = payload_card(S[0][0], S[2][1])                # the address of contact 1 with the IK of contact 3
rep = n.call("card_import_prepare", card=pm)
rec("card", "prepare_pin_mismatch", code(rep), rep)
ik_dup = payload_card(S[3][0], S[0][1])            # the IK of contact 1 under another address
rep = n.call("card_import_prepare", card=ik_dup)
rec("card", "prepare_ik_already_in_book", code(rep), rep)

# two tokens of the same new card: the second confirm finds the contact
rep1 = n.call("card_import_prepare", card=S[1][2])
rep2 = n.call("card_import_prepare", card=S[1][2])
t1, t2 = json.loads(rep1)["token"], json.loads(rep2)["token"]
r1 = n.call("card_import_confirm", token=t1, display_name="Contact Two")
r2 = n.call("card_import_confirm", token=t2, display_name="Contact Two")
rec("card", "confirm_ok_then_duplicate", code(r1), r1, code(r2), r2)
# an empty / whitespace name: the onion address is used instead
n.now[0] += 1000
r = n.call("card_import_prepare", card=S[2][2])
r3 = n.call("card_import_confirm", token=json.loads(r)["token"], display_name="")
n.now[0] += 1000
r = n.call("card_import_prepare", card=S[3][2])
r4 = n.call("card_import_confirm", token=json.loads(r)["token"], display_name="  \t ")
rec("card", "confirm_empty_name_uses_onion", code(r3), r3, code(r4), r4)

# queue limit
fills = []
for i in range(core_entry.CARD_IMPORT_MAX):
    fills.append(code(n.call("card_import_prepare", card=S[4][2])))
rep = n.call("card_import_prepare", card=S[4][2])
rec("card", "prepare_queue_full", code(rep), rep, ",".join(sorted(set(fills))), len(fills))
n.now[0] += core_entry.TOKEN_TTL_MS
rep = n.call("card_import_prepare", card=S[4][2])
rec("card", "prepare_after_expiry_clears_queue", code(rep), "ok" if json.loads(rep).get("ok") else rep)

# ---- contacts ----
# order: added_at_ms, then IK; the book now holds contacts 1..4
rep = n.call("contacts_list")
d = json.loads(rep)
rows = []
for c in d["contacts"]:
    on = any(c["name"] == card_mod.onion_address_from_pubkey(s[0]) for s in S)
    rows.append("%s|%s|%d" % (sha(c["ik"]), "<onion>" if on else c["name"], c["added_at_ms"]))
rec("contacts", "list_four", len(d["contacts"]), ",".join(sorted(d)),
    ",".join(sorted(d["contacts"][0])), *rows[:5])
srt = sorted(d["contacts"], key=lambda c: (c["added_at_ms"], c["ik"]))
rec("contacts", "list_sorted_by_added_then_ik", srt == d["contacts"])
rec("contacts", "list_ik_hex_len", ",".join(str(len(c["ik"])) for c in d["contacts"]))
# a tie of added_at_ms: two contacts with the same time, ordered by IK
m = Node()
m.call("restore_node", password=PASSWORD, mnemonic=FIXED)
for i in (5, 6):
    t = json.loads(m.call("card_import_prepare", card=S[i][2]))["token"]
    m.call("card_import_confirm", token=t, display_name="Tie %d" % i)   # same clock: equal added_at_ms
rep = m.call("contacts_list")
d = json.loads(rep)
rec("contacts", "list_tie_ordered_by_ik", len(d["contacts"]), d["contacts"][0]["added_at_ms"] ==
    d["contacts"][1]["added_at_ms"], d["contacts"][0]["ik"] < d["contacts"][1]["ik"],
    sha(d["contacts"][0]["ik"]), sha(d["contacts"][1]["ik"]),
    "|".join(c["name"] for c in d["contacts"]))
m.close()
fresh = Node()
fresh.call("restore_node", password=PASSWORD, mnemonic=FIXED)
rep = fresh.call("contacts_list")
rec("contacts", "list_empty", 0, rep)
rep = fresh.call("contacts_list", extra=1)
rec("contacts", "list_extra_arg", code(rep), rep)
fresh.close()
rep = Node().call("contacts_list")
rec("contacts", "list_node_closed", code(rep), rep)

# ---- tofu ----
rep = n.call("tofu_pending")
rec("tofu", "pending_empty", rep)
rep = n.call("tofu_answer", id="0" * 32, accept=True)
rec("tofu", "answer_unknown_id", code(rep), rep)
rep = n.call("tofu_answer", id=5, accept=True)
rec("tofu", "answer_id_not_str", code(rep), rep)
rep = n.call("tofu_answer", id="0" * 32, accept="yes")
rec("tofu", "answer_accept_not_bool", code(rep), rep)
rep = n.call("tofu_answer", id="0" * 32)
rec("tofu", "answer_missing_accept", code(rep), rep)
with mock.patch.object(core_entry, "_res_contact_nonce", lambda p: bytes(p)[:16]):
    sn_txt = " ".join(["12345"] * 12)
    q1 = n.state.tofu.request(S[5][1], sn_txt, b"A" * 16 + b"1")
    q2 = n.state.tofu.request(S[5][1], sn_txt, b"A" * 16 + b"2")       # duplicate nonce
    q3 = n.state.tofu.request(S[6][1], sn_txt, b"B" * 16)
    rep = n.call("tofu_pending")
    d = json.loads(rep)
    rec("tofu", "pending_first_fifo", norm(rep), q1, q2, q3, len(d["request"]["id"]),
        len(d["request"]["fingerprint"]), sha(d["request"]["fingerprint"]))
    rid = d["request"]["id"]
    rep = n.call("tofu_answer", id=rid, accept=False)
    rec("tofu", "answer_reject_no_link", code(rep), rep)
    rep = n.call("tofu_answer", id=rid, accept=False)
    rec("tofu", "answer_repeat_unknown", code(rep), rep)
    rep = n.call("tofu_pending")
    d = json.loads(rep)
    rec("tofu", "pending_second_after_first", d["request"] is not None, d["request"]["safety_number"] == sn_txt)
    full = [n.state.tofu.request(S[i % 7][1], sn_txt, bytes([i]) * 16) for i in range(10, 20)]
    rec("tofu", "queue_full", ",".join("1" if x else "0" for x in full))
    n.now[0] += core_entry.TOFU_PENDING_TTL_MS
    rep = n.call("tofu_pending")
    rec("tofu", "pending_after_ttl", rep)
    n.state.tofu.request(S[5][1], sn_txt, b"C" * 16)
    rep = n.call("close_node")
    rec("tofu", "close_clears_queue", code(rep), n.call("tofu_pending"), n.state.tofu.pending() == {"request": None})
    rec("tofu", "close_clears_card_imports", repr(n.state.card_imports))
n.close()

# ---- node closed: commands ----
c = Node()
for cmd, args in (("own_card", {}), ("contacts_list", {}), ("card_import_prepare", {"card": good}),
                  ("card_import_confirm", {"token": "0" * 32, "display_name": "X"}),
                  ("tofu_pending", {}), ("tofu_answer", {"id": "0" * 32, "accept": True})):
    rep = c.call(cmd, **args)
    rec("state", "closed_node:" + cmd, code(rep), rep)
c.close()

# ---- role ----
peers = [("core", core_ipc.Peer(role="core")), ("other", core_ipc.Peer(role="other")),
         ("empty", core_ipc.Peer(role="")), ("bare", core_ipc.Peer()), ("none", None)]
r = Node()
r.call("restore_node", password=PASSWORD, mnemonic=FIXED)
args_of = {"tofu_pending": {}, "tofu_answer": {"id": "0" * 32, "accept": True},
           "card_import_prepare": {"card": good},
           "card_import_confirm": {"token": "0" * 32, "display_name": "X"},
           "own_card": {}, "contacts_list": {},
           "restore_node": {"password": PASSWORD, "mnemonic": FIXED}}
for cmd in ("own_card", "card_import_prepare", "card_import_confirm", "contacts_list", "tofu_pending",
            "tofu_answer", "restore_node"):
    for lbl, p in peers:
        rep = r.call(cmd, peer=p, **args_of[cmd])
        rec("role", cmd, lbl, rep, ",".join(sorted(json.loads(rep))))
# window-only table of the whole 8.1-8.2 group (what the Python table says)
hh = core_entry.handlers(core_entry.CoreState(node=r.state.node))
for cmd in ("open_node", "create_node", "close_node", "restore_node", "own_card", "card_import_prepare",
            "card_import_confirm", "contacts_list", "tofu_pending", "tofu_answer"):
    rec("role", cmd, "table", getattr(hh[cmd], "core_wants_peer", False))
# nothing leaks: the reply of a refused card command has no card / token / contacts
rep = r.call("own_card", peer=core_ipc.Peer(role="core"))
rec("role", "own_card_refusal_has_no_card", "card" not in json.loads(rep))
rep = r.call("own_card", peer=WINDOW, peer_key="x")
rec("role", "peer_in_request_rejected", code(rep), rep)
r.close()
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
