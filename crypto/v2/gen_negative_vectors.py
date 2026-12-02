"""Generator of negative Ed25519 vectors (item 17.4 of the specification).

Run from crypto\\v2:  python gen_negative_vectors.py
Writes ed25519_negative_vectors.json next to itself. The output is deterministic:
test_ed25519_strict.py checks the file against build_vectors().

Each vector: a public key, a message, a signature, the expected rejection code of the strict
check, and the flag lenient_accepts — whether the vector is accepted by a "lenient" check
(lenient_verify below: y modulo p, the sign bit at x = 0 is ignored, S is not
bounded, the small order is not checked, the equation without cofactor). Vectors with
lenient_accepts = true are real forgeries that pass non-strict implementations;
the others show only the rejection code.

The signing key is the public test seed of RFC 8032 (TEST 1); there are no secrets here.
"""

import hashlib
import json
import os

import ed25519_strict as ed

P, L = ed.P, ed.L
SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
MSG = b"myrtana-v2 ed25519 negative vector"
VECTORS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ed25519_negative_vectors.json")


def lenient_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Non-strict check — only to show the difference from the strict one. Do not use."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    try:
        a_pt = ed._decode(public_key, False)
        r_pt = ed._decode(signature[:32], False)
    except ValueError:
        return False
    s = int.from_bytes(signature[32:], "little")
    k = ed._hram(signature[:32], public_key, message)
    return ed._eq(ed._mul(s, ed._B), ed._add(r_pt, ed._mul(k, a_pt)))


def _enc(y: int, sign: int) -> bytes:
    return (y | (sign << 255)).to_bytes(32, "little")


def _det_scalar(label: str) -> int:
    return int.from_bytes(hashlib.sha512(b"myrtana-negvec:" + label.encode()).digest(), "little") % L


def torsion_points():
    """Eight points of small order: i * T8, i = 0..7 (T8 is a point of order 8)."""
    y = 2
    while True:
        x = ed._recover_x(y, 0)
        if x is not None:
            t = ed._mul(L, (x, y, 1, x * y % P))
            if not ed._eq(ed._mul(4, t), ed._IDENTITY):
                break
        y += 1
    return [ed._mul(i, t) for i in range(8)]


def _grind(prefix_r: bytes, pub: bytes, name: str, ok):
    """Search for a message: the first MSG || "/" || name || "/" || counter for which ok(k)."""
    i = 0
    while True:
        msg = MSG + b"/" + name.encode() + b"/" + str(i).encode()
        k = ed._hram(prefix_r, pub, msg)
        if ok(k):
            return msg, k
        i += 1


def build_vectors() -> list:
    out = []

    def add(name, cls, pub, msg, sig, reason):
        out.append({
            "name": name, "class": cls, "public": pub.hex(), "message": msg.hex(),
            "signature": sig.hex(), "reason": reason,
            "lenient_accepts": lenient_verify(pub, msg, sig),
        })

    h = ed.expand_seed(SEED)
    a = int.from_bytes(h[:32], "little")
    pub = ed.public_from_seed(SEED)
    good = ed.sign(SEED, MSG)
    r_good, s_good = good[:32], int.from_bytes(good[32:], "little")
    tors = torsion_points()
    t8 = tors[1]
    mixed_pt = ed._add(ed._mul(a, ed._B), t8)       # A' = aB + T8: not of small order, with torsion
    mixed_pub = ed.encode_point(mixed_pt)

    # ---- S >= L
    for mult in (1, 2, 14):
        s = s_good + mult * L
        assert s < 2**256
        add(f"S_plus_{mult}L", "S_range", pub, MSG, r_good + s.to_bytes(32, "little"), ed.R_S_RANGE)
    add("S_equals_L", "S_range", pub, MSG, r_good + L.to_bytes(32, "little"), ed.R_S_RANGE)
    add("S_all_ones", "S_range", pub, MSG, r_good + b"\xff" * 32, ed.R_S_RANGE)
    # S = 0 + L with A and R — the neutral element: the S check goes first.
    ident = _enc(1, 0)
    add("S_equals_L_identity_A_R", "S_range", ident, MSG, ident + L.to_bytes(32, "little"), ed.R_S_RANGE)

    # ---- non-canonical A: encodings of points of small order (forgery is possible)
    small_noncanon = [
        ("y_p_sign0", _enc(P, 0)), ("y_p_sign1", _enc(P, 1)),
        ("y_p_plus_1_sign0", _enc(P + 1, 0)), ("y_p_plus_1_sign1", _enc(P + 1, 1)),
        ("y_1_sign1", _enc(1, 1)), ("y_p_minus_1_sign1", _enc(P - 1, 1)),
    ]
    for label, enc in small_noncanon:
        name = "A_noncanonical_" + label
        a_pt = ed._decode(enc, False)
        s = _det_scalar(name)
        r_bytes = ed.encode_point(ed._mul(s, ed._B))
        msg, _ = _grind(r_bytes, enc, name, lambda k: ed._eq(ed._mul(k, a_pt), ed._IDENTITY))
        add(name, "A_noncanonical", enc, msg, r_bytes + s.to_bytes(32, "little"), ed.R_A_NONCANONICAL)
    # non-canonical A: y = p + k, a point on the curve, not of small order (cannot be forged)
    for k in range(2, 19):
        if ed._recover_x(k, 0) is not None:
            add(f"A_noncanonical_y_p_plus_{k}", "A_noncanonical", _enc(P + k, 0), MSG, good, ed.R_A_NONCANONICAL)

    # ---- non-canonical R
    # the neutral element in non-canonical form, honest key: S = k*a
    for label, enc in (("y_p_plus_1_sign0", _enc(P + 1, 0)), ("y_p_plus_1_sign1", _enc(P + 1, 1)),
                       ("y_1_sign1", _enc(1, 1))):
        name = "R_noncanonical_" + label
        msg = MSG + b"/" + name.encode()
        s = ed._hram(enc, pub, msg) * a % L
        add(name, "R_noncanonical", pub, msg, enc + s.to_bytes(32, "little"), ed.R_R_NONCANONICAL)
    # points of order 2 and 4 in non-canonical form, key with torsion: R = -k*T8, S = k*a
    for label, enc in (("y_p_sign0", _enc(P, 0)), ("y_p_sign1", _enc(P, 1)),
                       ("y_p_minus_1_sign1", _enc(P - 1, 1))):
        name = "R_noncanonical_" + label
        target = ed._decode(enc, False)
        msg, k = _grind(enc, mixed_pub, name, lambda k: ed._eq(ed._neg(ed._mul(k, t8)), target))
        add(name, "R_noncanonical", mixed_pub, msg, enc + (k * a % L).to_bytes(32, "little"), ed.R_R_NONCANONICAL)
    for k in range(2, 19):
        if ed._recover_x(k, 0) is not None:
            add(f"R_noncanonical_y_p_plus_{k}", "R_noncanonical", pub, MSG,
                _enc(P + k, 0) + good[32:], ed.R_R_NONCANONICAL)

    # ---- small order, canonical encodings (all eight points)
    for i, t in enumerate(tors):
        enc = ed.encode_point(t)
        name = f"A_small_order_{i}"
        s = _det_scalar(name)
        r_bytes = ed.encode_point(ed._mul(s, ed._B))
        msg, _ = _grind(r_bytes, enc, name, lambda k, t=t: ed._eq(ed._mul(k, t), ed._IDENTITY))
        add(name, "A_small_order", enc, msg, r_bytes + s.to_bytes(32, "little"), ed.R_A_SMALL_ORDER)
    for i, t in enumerate(tors):
        enc = ed.encode_point(t)
        name = f"R_small_order_{i}"
        msg, k = _grind(enc, mixed_pub, name, lambda k, t=t: ed._eq(ed._neg(ed._mul(k, t8)), t))
        add(name, "R_small_order", mixed_pub, msg, enc + (k * a % L).to_bytes(32, "little"), ed.R_R_SMALL_ORDER)
    # the neutral R with an honest key
    name = "R_small_order_identity_honest_key"
    msg = MSG + b"/" + name.encode()
    add(name, "R_small_order", pub, msg, ident + (ed._hram(ident, pub, msg) * a % L).to_bytes(32, "little"),
        ed.R_R_SMALL_ORDER)

    # ---- points not on the curve
    add("A_not_on_curve_y_2", "not_on_curve", _enc(2, 0), MSG, good, ed.R_A_NOT_ON_CURVE)
    add("R_not_on_curve_y_2", "not_on_curve", pub, MSG, _enc(2, 0) + good[32:], ed.R_R_NOT_ON_CURVE)
    return out


def render() -> str:
    return json.dumps(build_vectors(), indent=1, ensure_ascii=True) + "\n"


if __name__ == "__main__":
    text = render()
    with open(VECTORS_FILE, "w", encoding="ascii", newline="\n") as f:
        f.write(text)
    print(f"{len(json.loads(text))} vectors -> {VECTORS_FILE}")
