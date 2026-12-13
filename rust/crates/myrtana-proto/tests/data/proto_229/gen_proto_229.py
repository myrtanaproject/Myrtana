"""Task 229 (step 5.7): the Python reference for the contact card `myrtana:` and the address book
(myrtana_proto::card, myrtana_proto::node_layer, the address book methods of myrtana-store).

Usage:  python -B -I gen_proto_229.py <dir-with-crypto-v2> <output.json>

<dir-with-crypto-v2> is the format 2 Python tree (card.py, storage.py, core_entry.py, ...).
Synthetic data only. The output is deterministic (no random values and no paths in it).

Sections of the output:
  vectors      - (onion seed, ik seed) -> (onion_pub, ik_pub, card, onion_address) and the own card
  decode       - texts (hex of UTF-8) -> "ok:<onion_pub hex>,<ik_pub hex>" | "err:<text>"
  encode_err   - the refusals of encode_card (key lengths)
  verify       - verify_against_card(card_pub, ik_b)
  onion_addr   - onion_address_from_pubkey (length refusals)
  scenarios    - operations over a real storage.KeyStore file: "ops", "res" (the result of every
                 operation as a string) and "ev" (the number of STORE_INTEGRITY_FAILED records the
                 Python store wrote to its log during the operation).
"""
import hashlib
import json
import logging
import os
import sqlite3
import sys
import tempfile
import unicodedata  # noqa: F401  (str.isspace / upper are the built-in ones)

V2, OUT = sys.argv[1], sys.argv[2]
sys.path.insert(0, V2)
import test_fastsync  # noqa: F401,E402
import card  # noqa: E402
import core_entry  # noqa: E402
import derive  # noqa: E402
import ed25519_lib  # noqa: E402
import ed25519_strict  # noqa: E402
import storage  # noqa: E402

PASSWORD = "proto229-synthetic-password-xyz"
SALT = bytes(range(16))
P = 2**255 - 19


def sha(s):
    return hashlib.sha256(s.encode()).digest()


def ik_seed(n):
    return sha("proto229-ik-" + n)


def onion_seed(n):
    return sha("proto229-onion-" + n)


def ik_pub(n):
    return ed25519_lib.public_from_seed(ik_seed(n))


def onion_pub(n):
    return derive.onion_public_from_seed(bytearray(onion_seed(n)))


def addr(n):
    return derive.onion_address(onion_pub(n))


def cardof(n):
    return card.encode_card(onion_pub(n), ik_pub(n))


# ------------------------------------------------------------------ the log of the store
class Capture(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.msgs = []

    def emit(self, record):
        self.msgs.append(record.getMessage())


CAP = Capture()
_lg = logging.getLogger("myrtana.protocol")
_lg.setLevel(logging.DEBUG)
_lg.addHandler(CAP)
_lg.propagate = False


def events():
    n = sum(1 for m in CAP.msgs if m == storage.STORE_INTEGRITY_FAILED)
    other = [m for m in CAP.msgs if m != storage.STORE_INTEGRITY_FAILED]
    assert not other, other
    CAP.msgs.clear()
    return n


# ------------------------------------------------------------------ card vectors
vectors = []
for n in ["alice", "bob", "carol", "dave", "node"]:
    op, ip = onion_pub(n), ik_pub(n)
    vectors.append({"name": n, "onion_seed": onion_seed(n).hex(), "ik_seed": ik_seed(n).hex(),
                    "onion_pub": op.hex(), "ik_pub": ip.hex(),
                    "card": card.encode_card(op, ip), "onion_address": derive.onion_address(op)})
    assert card.decode_card(vectors[-1]["card"]) == (op, ip)
    assert card.onion_address_from_pubkey(op) == vectors[-1]["onion_address"]


def le(y, sign=0):
    return (y | (sign << 255)).to_bytes(32, "little")


def find_off_curve():
    for y in range(2, 1000):
        b = le(y)
        try:
            ed25519_strict.decode_point(b)
        except Exception:
            return b
    raise AssertionError("no off-curve y")


OFF_CURVE = find_off_curve()
IDENTITY = le(1)                    # (0, 1): canonical, on the curve, order 1
ORDER2 = le(P - 1)                  # (0, -1): order 2
ORDER4 = le(0)                      # y = 0: order 4
ORDER8 = bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")
ORDER8B = bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05")
NONCANON_Y = le(P + 1)              # y >= p (the identity, not canonical)
NONCANON_Y_P = le(P)                # y == p
MINUS_ZERO = le(1, 1)               # y = 1, x = 0 with the sign bit: "-0"
GOOD_O, GOOD_I = onion_pub("alice"), ik_pub("alice")
GOOD = card.encode_card(GOOD_O, GOOD_I)
BODY = GOOD[len(card.CARD_PREFIX):]


def enc(o, i):
    return card.encode_card(o, i)


def swap_char(s, idx, ch):
    return s[:idx] + ch + s[idx + 1:]


def find_card_with(sub):
    for k in range(1, 5000):
        o = derive.onion_public_from_seed(bytearray(sha("proto229-scan-o-%d" % k)))
        i = ed25519_lib.public_from_seed(sha("proto229-scan-i-%d" % k))
        c = card.encode_card(o, i)
        if sub in c[len(card.CARD_PREFIX):]:
            return c
    raise AssertionError(sub)


CARD_SS = find_card_with("SS")
CARD_S = GOOD if "S" in BODY else find_card_with("S")
CARD_I = GOOD if "I" in BODY else find_card_with("I")

decode_cases = []


def dcase(name, text):
    try:
        o, i = card.decode_card(text)
        res = "ok:%s,%s" % (o.hex(), i.hex())
    except ValueError as e:
        res = "err:" + str(e)
    decode_cases.append({"name": name, "text_hex": text.encode("utf-8").hex(), "res": res})


dcase("valid", GOOD)
dcase("lower_all", GOOD.lower())
dcase("upper_prefix", GOOD.upper())
dcase("mixed_case", GOOD[:10].upper() + GOOD[10:30].lower() + GOOD[30:])
dcase("spaces_edges", "   " + GOOD + "  ")
dcase("tab_nl_edges", "\t\n" + GOOD + "\r\n\x0b\x0c")
dcase("fs_gs_rs_us_edges", "\x1c\x1d\x1e\x1f" + GOOD + "\x1f\x1e\x1d\x1c")
dcase("unicode_space_edges", "\u0085 " + GOOD + " 　     ")
dcase("zero_width_edge", "​" + GOOD)
dcase("bom_edge", "﻿" + GOOD)
dcase("nul_edge", GOOD + "\x00")
dcase("inner_space", GOOD[:30] + " " + GOOD[30:])
dcase("inner_tab", GOOD[:30] + "\t" + GOOD[30:])
dcase("empty", "")
dcase("only_spaces", "   ")
dcase("prefix_only", "myrtana:")
dcase("no_prefix", BODY)
dcase("prefix_short", "myrtan:" + BODY)
dcase("prefix_wrong", "myrtanb:" + BODY)
dcase("prefix_double", "myrtana:myrtana:" + BODY)
dcase("prefix_space", "myrtana: " + BODY)
dcase("prefix_no_colon", "myrtana" + BODY)
dcase("len_minus_1", GOOD[:-1])
dcase("len_plus_1", GOOD + "A")
dcase("len_minus_2", GOOD[:-2])
dcase("len_plus_8", GOOD + "AAAAAAAA")
dcase("padding_equals_tail", GOOD + "=")
dcase("padding_replaces_last", GOOD[:-1] + "=")
dcase("padding_six", GOOD + "======")
dcase("padding_in_middle", swap_char(GOOD, 20, "="))
for ch in "0189":
    dcase("not_base32_" + ch, swap_char(GOOD, 25, ch))
dcase("not_base32_dash", swap_char(GOOD, 25, "-"))
dcase("not_base32_nonascii", swap_char(GOOD, 25, "é"))
dcase("not_base32_cyrillic_a", swap_char(GOOD, 25, "а"))
_li = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".index(GOOD[-1])
assert _li % 4 == 0
for k in (1, 2, 3):      # the same data bits, a non-zero tail: only the canonical form refuses
    dcase("trailing_bits_%d" % k, GOOD[:-1] + "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[_li | k])
# a good card whose last character is replaced by a character with zero tail bits: the checksum fails
alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
other_last = [c for c in alpha if alpha.index(c) % 4 == 0 and c != GOOD[-1]][0]
dcase("last_char_checksum", GOOD[:-1] + other_last)
dcase("first_char_checksum", swap_char(GOOD, 8, "A" if GOOD[8] != "A" else "B"))
# a wrong checksum on valid keys
bad_sum = bytes(a ^ 0x01 for a in card._checksum(GOOD_O, GOOD_I))
import base64  # noqa: E402
dcase("checksum_flipped",
      "myrtana:" + base64.b32encode(GOOD_O + GOOD_I + bad_sum).decode().rstrip("="))
dcase("checksum_of_swapped_keys",
      "myrtana:" + base64.b32encode(GOOD_O + GOOD_I + card._checksum(GOOD_I, GOOD_O))
      .decode().rstrip("="))
dcase("swapped_keys_valid_checksum", enc(GOOD_I, GOOD_O))
dcase("onion_noncanonical_y_ge_p", enc(NONCANON_Y, GOOD_I))
dcase("onion_noncanonical_y_eq_p", enc(NONCANON_Y_P, GOOD_I))
dcase("onion_minus_zero", enc(MINUS_ZERO, GOOD_I))
dcase("onion_off_curve", enc(OFF_CURVE, GOOD_I))
dcase("ik_noncanonical_y_ge_p", enc(GOOD_O, NONCANON_Y))
dcase("ik_noncanonical_y_eq_p", enc(GOOD_O, NONCANON_Y_P))
dcase("ik_minus_zero", enc(GOOD_O, MINUS_ZERO))
dcase("ik_off_curve", enc(GOOD_O, OFF_CURVE))
dcase("ik_identity", enc(GOOD_O, IDENTITY))
dcase("ik_order2", enc(GOOD_O, ORDER2))
dcase("ik_order4", enc(GOOD_O, ORDER4))
dcase("ik_order8", enc(GOOD_O, ORDER8))
dcase("ik_order8b", enc(GOOD_O, ORDER8B))
dcase("onion_identity_ok", enc(IDENTITY, GOOD_I))
dcase("onion_order8_ok", enc(ORDER8, GOOD_I))
dcase("both_small_order", enc(IDENTITY, IDENTITY))
dcase("onion_bad_and_ik_small", enc(OFF_CURVE, IDENTITY))
dcase("onion_noncanon_and_ik_small", enc(NONCANON_Y, IDENTITY))
dcase("onion_small_ik_noncanon", enc(IDENTITY, NONCANON_Y))
# the full Unicode case mapping of str.upper(): sharp s -> SS, long s -> S, dotless i -> I
i_ss = CARD_SS.index("SS", len("myrtana:"))
dcase("upper_sharp_s", CARD_SS[:i_ss] + "ß" + CARD_SS[i_ss + 2:])
i_s = CARD_S.index("S", len("myrtana:"))
dcase("upper_long_s", CARD_S[:i_s] + "ſ" + CARD_S[i_s + 1:])
i_i = CARD_I.index("I", len("myrtana:"))
dcase("upper_dotless_i", CARD_I[:i_i] + "ı" + CARD_I[i_i + 1:])
dcase("lower_prefix_kelvin_body", "myrtana:" + BODY.replace("K", "K") if "K" in BODY else GOOD)
dcase("tail_garbage_after_space", GOOD + " x")
dcase("two_cards", GOOD + GOOD)
dcase("non_str_like_bytes_text", GOOD.replace("myrtana:", "b'myrtana:") + "'")

encode_err = []
for name, o, i in [("onion_31", bytes(31), GOOD_I), ("onion_33", bytes(33), GOOD_I),
                   ("onion_0", b"", GOOD_I), ("ik_31", GOOD_O, bytes(31)),
                   ("ik_33", GOOD_O, bytes(33)), ("ik_0", GOOD_O, b""),
                   ("both_bad", bytes(5), bytes(5))]:
    try:
        card.encode_card(o, i)
        res = "ok"
    except ValueError as e:
        res = "err:" + str(e)
    encode_err.append({"name": name, "onion_hex": o.hex(), "ik_hex": i.hex(), "res": res})

verify = []
BOB_I = ik_pub("bob")
for name, a, b in [("equal", GOOD_I, GOOD_I), ("other_key", GOOD_I, BOB_I),
                   ("one_bit", GOOD_I, bytes([GOOD_I[0] ^ 1]) + GOOD_I[1:]),
                   ("last_bit", GOOD_I, GOOD_I[:-1] + bytes([GOOD_I[-1] ^ 0x80])),
                   ("short_b", GOOD_I, GOOD_I[:31]), ("long_b", GOOD_I, GOOD_I + b"\x00"),
                   ("short_a", GOOD_I[:31], GOOD_I), ("empty_b", GOOD_I, b""),
                   ("empty_both", b"", b""), ("zero_keys", bytes(32), bytes(32)),
                   ("onion_vs_ik", GOOD_I, GOOD_O)]:
    verify.append({"name": name, "card_pub": a.hex(), "ik_b": b.hex(),
                   "res": "b:1" if card.verify_against_card(a, b) else "b:0"})

onion_addr = []
for name, k in [("alice", GOOD_O), ("bob", onion_pub("bob")), ("zero", bytes(32)),
                ("identity", IDENTITY), ("k31", bytes(31)), ("k33", bytes(33)), ("k0", b"")]:
    try:
        res = "ok:" + card.onion_address_from_pubkey(k)
    except ValueError as e:
        res = "err:" + str(e)
    onion_addr.append({"name": name, "pub": k.hex(), "res": res})


# ------------------------------------------------------------------ store scenarios
class Runner:
    def __init__(self, seeds):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "k.sqlite")
        self.store = storage.KeyStore.create(
            self.path, PASSWORD, salt=SALT,
            node_seeds=None if seeds is None else (bytes.fromhex(seeds[0]), bytes.fromhex(seeds[1])))
        self.key = self.store._status_mac_key
        events()

    def close(self):
        self.store.close()
        self.tmp.cleanup()

    def sql(self, f):
        db = sqlite3.connect(self.path)
        try:
            r = f(db)
            db.commit()
            return r
        finally:
            db.close()

    def fix_state(self, db):
        macs = [bytes(r[0]) for r in db.execute("SELECT row_mac FROM contacts ORDER BY ik")]
        db.execute("UPDATE meta SET value = ? WHERE name = ?",
                   (storage.contacts_state_mac(self.key, macs), storage.META_CONTACTS_STATE_MAC))

    def run(self, op):
        try:
            return self._run(op)
        except Exception as e:  # noqa: BLE001 - the text of every refusal is the result
            return "err:" + str(e)

    def _run(self, op):
        name, a = op[0], op[1:]
        h = bytes.fromhex
        s = self.store
        if name == "has":
            return "b:1" if s.address_book_has(h(a[0])) else "b:0"
        if name == "get_by_onion":
            r = s.address_book_get_by_onion(a[0])
            return "none" if r is None else "c:%s,%s,%d" % (bytes(r[0]).hex(), r[1], r[2])
        if name == "list":
            return "l:" + ";".join("%s,%s,%s,%d" % (bytes(i).hex(), o, n, t)
                                   for i, o, n, t in s.address_book_list())
        if name == "store_add":
            s.address_book_add(h(a[0]), a[1], a[2], a[3])
            return "ok"
        if name == "pin":
            return card.pin_status(s, a[0], h(a[1]))
        if name == "conflict":
            c = core_entry._card_conflict(s, a[0], h(a[1]))
            return "none" if c is None else c
        if name == "prepare":
            c, ik = core_entry._card_prepare_in_node(s, a[0], h(a[1]))
            return "ik:" + bytes(ik).hex() if c is None else c
        if name == "prepare_card":
            try:
                o, i = card.decode_card(bytes.fromhex(a[0]).decode("utf-8"))
                onion = card.onion_address_from_pubkey(o)
            except (ValueError, TypeError):
                return "BAD_ARG"
            c, ik = core_entry._card_prepare_in_node(s, onion, bytes(i))
            return "ik:" + bytes(ik).hex() if c is None else c
        if name == "card_add":
            c = core_entry._card_add_in_node(s, a[0], h(a[1]), a[2], a[3])
            return "ok" if c is None else c
        if name == "own_card":
            c = core_entry._own_card_in_node(s)
            return "none" if c is None else c
        if name == "corrupt":      # kind, ik, fix_state
            kind, ik, fix = a[0], h(a[1]), a[2]

            def f(db):
                if kind == "added_at_ms":
                    db.execute("UPDATE contacts SET added_at_ms = added_at_ms + 1 WHERE ik = ?", (ik,))
                elif kind == "ver":
                    db.execute("UPDATE contacts SET ver = ver + 1 WHERE ik = ?", (ik,))
                elif kind == "row_mac":
                    db.execute("UPDATE contacts SET row_mac = zeroblob(32) WHERE ik = ?", (ik,))
                elif kind == "name_ct":
                    db.execute("UPDATE contacts SET display_name = substr(display_name, 1, 29)"
                               " WHERE ik = ?", (ik,))
                elif kind == "name_ct_flip":      # the last byte of the blob (the tag) is flipped
                    blob = bytes(db.execute("SELECT display_name FROM contacts WHERE ik = ?",
                                            (ik,)).fetchone()[0])
                    db.execute("UPDATE contacts SET display_name = ? WHERE ik = ?",
                               (blob[:-1] + bytes([blob[-1] ^ 0x01]), ik))
                else:
                    raise AssertionError(kind)
                if fix:
                    self.fix_state(db)
            self.sql(f)
            return "ok"
        if name == "forge_index":      # target ik gets the blind index of the row `source ik`
            target, source = h(a[0]), h(a[1])

            def f(db):
                idx = bytes(db.execute("SELECT onion_index FROM contacts WHERE ik = ?",
                                       (source,)).fetchone()[0])
                db.execute("DELETE FROM contacts WHERE ik = ?", (source,))
                ik, _i, onion_ct, name_ct, added, ver, _m = db.execute(
                    "SELECT ik, onion_index, onion_address, display_name, added_at_ms, ver, row_mac"
                    " FROM contacts WHERE ik = ?", (target,)).fetchone()
                mac = storage.contacts_row_mac(self.key, bytes(ik), idx, bytes(onion_ct),
                                               bytes(name_ct), added, ver)
                db.execute("UPDATE contacts SET onion_index = ?, row_mac = ? WHERE ik = ?",
                           (idx, mac, target))
                self.fix_state(db)
            self.sql(f)
            return "ok"
        raise AssertionError(name)


scenarios = []


def scenario(name, seeds, ops):
    r = Runner(seeds)
    res, ev = [], []
    try:
        for op in ops:
            events()
            res.append(r.run(op))
            ev.append(events())
    finally:
        r.close()
    scenarios.append({"name": name, "seeds": seeds, "ops": ops, "res": res, "ev": ev})


NODE_SEEDS = [ik_seed("node").hex(), onion_seed("node").hex()]
H = lambda b: b.hex()  # noqa: E731
A_IK, B_IK, C_IK, D_IK, N_IK = (H(ik_pub(x)) for x in ["alice", "bob", "carol", "dave", "node"])
A_AD, B_AD, C_AD, D_AD, N_AD = (addr(x) for x in ["alice", "bob", "carol", "dave", "node"])

# 1. the address book without damage
ops = [
    ["has", A_IK], ["get_by_onion", A_AD], ["list"], ["pin", A_AD, A_IK],
    ["store_add", A_IK, A_AD, "Alice", 1000],
    ["has", A_IK], ["has", B_IK], ["get_by_onion", A_AD], ["get_by_onion", B_AD], ["list"],
    ["store_add", B_IK, B_AD, "Bob", 2000],
    ["list"], ["get_by_onion", B_AD],
    ["store_add", A_IK, A_AD, "Alice", 1000],          # the same pair
    ["store_add", A_IK, C_AD, "Alice2", 1000],         # the same IK, another address
    ["store_add", C_IK, A_AD, "Carol", 3000],          # another IK, the same address
    ["store_add", C_IK, "not-an-address", "Carol", 3000],
    ["store_add", C_IK, C_AD, "", 3000],
    ["store_add", C_IK, C_AD, "Carol", -1],
    ["has", C_IK], ["list"],
    # the lookup by the address: the canonical record only
    ["get_by_onion", A_AD.upper()], ["get_by_onion", A_AD[:-1]], ["get_by_onion", A_AD + "x"],
    ["get_by_onion", A_AD[:-6]], ["get_by_onion", ""], ["get_by_onion", "x"],
    ["get_by_onion", A_AD[:10] + A_AD[10:].upper()],
    ["get_by_onion", A_AD.replace(".onion", "")],
    ["get_by_onion", " " + A_AD],
    ["get_by_onion", A_AD[:-8] + "aaaaaaaa"],           # a wrong checksum / version
    # pin_status
    ["pin", C_AD, C_IK], ["pin", A_AD, A_IK], ["pin", A_AD, B_IK], ["pin", B_AD, B_IK],
    ["pin", B_AD, A_IK],
    ["pin", "x", A_IK], ["pin", A_AD.upper(), A_IK], ["pin", A_AD[:-1], A_IK],
    ["pin", A_AD, A_IK[:-2]], ["pin", A_AD, A_IK + "00"], ["pin", A_AD, ""],
    ["pin", "x", ""],                                    # the address is checked first
    ["pin", C_AD, A_IK[:-2]],
]
scenario("book_plain", None, ops)

# 2. damaged rows: has / get_by_onion / list / pin / card_* on every kind of damage
for kind in ["added_at_ms", "ver", "row_mac", "name_ct", "name_ct_flip"]:
    for fix in (False, True):
        ops = [
            ["store_add", A_IK, A_AD, "Alice", 1000],
            ["store_add", B_IK, B_AD, "Bobby", 2000],
            ["has", A_IK], ["get_by_onion", A_AD], ["pin", A_AD, A_IK], ["list"],
            ["corrupt", kind, A_IK, fix],
            ["has", A_IK],                       # damaged: absent + the event
            ["has", B_IK],                       # not damaged
            ["has", C_IK],
            ["get_by_onion", A_AD],              # RowMac + the event
            ["get_by_onion", B_AD],
            ["get_by_onion", C_AD],
            ["pin", A_AD, A_IK],                 # UNKNOWN
            ["pin", A_AD, C_IK],
            ["pin", B_AD, B_IK],
            ["pin", C_AD, A_IK],                 # no row for the address: NONE
            ["list"],
            ["conflict", A_AD, A_IK],            # STORAGE_ERROR
            ["conflict", A_AD, C_IK],
            ["conflict", C_AD, A_IK],            # the IK of the damaged row: the event, no conflict
            ["conflict", C_AD, C_IK],
            ["prepare", A_AD, A_IK],
            ["prepare", C_AD, A_IK],
            ["card_add", A_AD, A_IK, "Alice", 1000],
            ["card_add", C_AD, A_IK, "Alice", 1000],       # CONTACT_EXISTS (the PK) + the event
            ["card_add", C_AD, C_IK, "Carol", 3000],       # a new contact next to the damage
            ["list"], ["has", C_IK], ["get_by_onion", C_AD],
        ]
        scenario("book_damaged_%s_%s" % (kind, "state_fixed" if fix else "state_old"), None, ops)

# 3. the index matches, the decrypted address does not (valid row_mac, state recomputed)
ops = [
    ["store_add", A_IK, A_AD, "Alice", 1000], ["store_add", B_IK, B_AD, "Bob", 2000],
    ["forge_index", B_IK, A_IK],          # Bob's row now sits under the blind index of Alice's address
    ["has", B_IK], ["has", A_IK],
    ["get_by_onion", A_AD],               # the decrypted address (Bob's) is not the asked one
    ["get_by_onion", B_AD],               # no row with the index of Bob's address
    ["pin", A_AD, B_IK], ["pin", A_AD, A_IK], ["pin", B_AD, B_IK],
    ["conflict", A_AD, B_IK], ["conflict", B_AD, B_IK], ["conflict", C_AD, B_IK],
    ["card_add", A_AD, C_IK, "Carol", 1], ["card_add", B_AD, C_IK, "Carol", 1],
    ["list"],
]
scenario("book_index_forged", None, ops)

# 4. the card import over the book, with node seeds
CARD_BOB = cardof("bob")
CARD_NODE = cardof("node")
ops = [
    ["own_card"],
    ["prepare", B_AD, B_IK], ["prepare_card", CARD_BOB.encode().hex()],
    ["prepare_card", CARD_NODE.encode().hex()], ["prepare", N_AD, N_IK],
    ["prepare", B_AD, N_IK],                        # OWN_CARD before the book (any address)
    ["prepare_card", "00ff"], ["prepare_card", GOOD.upper().encode().hex()],
    ["prepare_card", ("  " + CARD_BOB.lower() + "\n").encode().hex()],
    ["prepare_card", enc(GOOD_O, IDENTITY).encode().hex()],
    ["conflict", B_AD, B_IK], ["conflict", "x", B_IK], ["conflict", B_AD.upper(), B_IK],
    ["card_add", B_AD, B_IK, "Bob", 5000],
    ["conflict", B_AD, B_IK],                       # CONTACT_EXISTS: the same pair
    ["card_add", B_AD, B_IK, "Bob", 5000],          # repeated: CONTACT_EXISTS
    ["prepare", B_AD, B_IK], ["prepare_card", CARD_BOB.encode().hex()],
    ["conflict", B_AD, C_IK],                       # PIN_MISMATCH
    ["prepare", B_AD, C_IK],
    ["card_add", B_AD, C_IK, "Carol", 5000],
    ["conflict", C_AD, B_IK],                       # CONTACT_EXISTS: the IK under another address
    ["prepare", C_AD, B_IK], ["card_add", C_AD, B_IK, "Bobby", 5000],
    ["conflict", C_AD, C_IK], ["prepare", C_AD, C_IK],
    ["card_add", C_AD, C_IK, "Carol", 6000],        # a new contact
    ["card_add", "x", C_IK, "Carol", 6000],         # BAD_ARG
    ["card_add", D_AD, D_IK, "", 7000],             # the store refuses the name
    ["card_add", D_AD, D_IK, "Dave", -1],           # the store refuses added_at_ms
    ["card_add", D_AD, D_IK, "D" * 65, 7000],
    ["card_add", D_AD, D_IK, "Dave\x00", 7000],
    ["has", D_IK], ["card_add", D_AD, D_IK, "Dave", 7000], ["has", D_IK],
    ["list"], ["own_card"],
    ["pin", C_AD, C_IK], ["pin", C_AD, B_IK], ["pin", D_AD, D_IK],
]
scenario("card_node_with_seeds", NODE_SEEDS, ops)

# 5. a store without seeds
ops = [
    ["own_card"], ["prepare", B_AD, B_IK], ["prepare", B_AD, N_IK],
    ["prepare_card", CARD_BOB.encode().hex()], ["prepare_card", "zz".encode().hex()],
    ["conflict", B_AD, B_IK], ["card_add", B_AD, B_IK, "Bob", 1],
    ["conflict", B_AD, B_IK], ["prepare", B_AD, B_IK], ["prepare", B_AD, C_IK],
]
scenario("card_node_without_seeds", None, ops)

# 6. the node with seeds and a damaged row at the import
ops = [
    ["card_add", B_AD, B_IK, "Bob", 5000],
    ["corrupt", "row_mac", B_IK, True],
    ["prepare", B_AD, B_IK], ["prepare", B_AD, C_IK], ["prepare", C_AD, B_IK],
    ["prepare", C_AD, C_IK], ["prepare", B_AD, N_IK], ["prepare", C_AD, N_IK],
    ["prepare_card", CARD_BOB.encode().hex()],
    ["card_add", B_AD, B_IK, "Bob", 5000], ["card_add", C_AD, B_IK, "Bob", 5000],
    ["card_add", C_AD, C_IK, "Carol", 5000], ["list"],
]
scenario("card_node_damaged_row", NODE_SEEDS, ops)

# 7. own_card from seeds of other labels
for label in ["alice", "carol"]:
    sds = [ik_seed(label).hex(), onion_seed(label).hex()]
    scenario("own_card_" + label, sds, [["own_card"], ["prepare", B_AD, H(ik_pub(label))]])

doc = {"about": "task 229 Python reference, synthetic data (gen_proto_229.py)",
       "constants": {"CARD_PREFIX": card.CARD_PREFIX, "CARD_B32_LEN": card.CARD_B32_LEN,
                     "CARD_CHECKSUM_DOMAIN": card.CARD_CHECKSUM_DOMAIN.decode()},
       "vectors": vectors, "decode": decode_cases, "encode_err": encode_err, "verify": verify,
       "onion_addr": onion_addr, "scenarios": scenarios}
with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    json.dump(doc, f, indent=1)
    f.write("\n")
print("vectors", len(vectors), "decode", len(decode_cases), "verify", len(verify),
      "scenarios", len(scenarios), "ops", sum(len(x["ops"]) for x in scenarios))
