"""Deterministic fuzzing of the wire.py parsers and the wire_verify.py verifiers.

Run from crypto\\v2:  python -B fuzz_wire.py

Every input is derived from random.Random(SEED) (one generator per function), so a run is
reproducible. Criteria:
  * only the documented exception classes are allowed: wire.ParseError for parse_*,
    wire.ParseError and wire_verify.SignatureError for verify_*; anything else (including a
    plain ValueError, which the exact-class check does not accept) is an unexpected exception;
  * no hangs: the wall time of every call is measured and compared with TIME_LIMIT_S
    (no signals, so it works on Windows);
  * no memory growth: tracemalloc, the traced size after a warm-up and after the series
    is compared (GROWTH_LIMIT bytes), the peak is reported.

Exit code 0 if there are no unexpected exceptions, slow inputs or memory growth, otherwise 1.
"""

import gc
import random
import sys
import time
import tracemalloc

import test_wire_verify as tv
import wire
import wire_verify as wv

SEED = 180
INPUTS_PER_FUNCTION = 2000
TIME_LIMIT_S = 1.0
GROWTH_LIMIT = 1 << 20          # 1 MiB of traced memory after the series vs after the warm-up
WARMUP = 50

PARSE_ERR = (wire.ParseError,)
VERIFY_ERR = (wire.ParseError, wv.SignatureError)


def _valid_packets():
    """Correct packets per function, built with the helpers of the tests."""
    return {
        "req_bundle": [tv.req_bundle()],
        "res_bundle": [tv.res_bundle()],
        "ack_bundle": [tv.ack_bundle(False), tv.ack_bundle(True)],
        "req_contact": [tv.req_contact()],
        "res_contact": [tv.res_contact()],
        "error": [tv.error_packet(t) for t in sorted(wire.ERR_LEN)],
        "envelope": [tv.envelope(False), tv.envelope(True)],
    }


# name -> (callable, kind of packet, extra-argument kind, allowed exception classes)
TARGETS = [
    ("wire.parse_req_bundle", wire.parse_req_bundle, "req_bundle", None, PARSE_ERR),
    ("wire.parse_res_bundle", wire.parse_res_bundle, "res_bundle", None, PARSE_ERR),
    ("wire.parse_ack_bundle", wire.parse_ack_bundle, "ack_bundle", None, PARSE_ERR),
    ("wire.parse_req_contact", wire.parse_req_contact, "req_contact", None, PARSE_ERR),
    ("wire.parse_res_contact", wire.parse_res_contact, "res_contact", None, PARSE_ERR),
    ("wire.parse_error", wire.parse_error, "error", None, PARSE_ERR),
    ("wire.parse_envelope", wire.parse_envelope, "envelope", None, PARSE_ERR),
    ("wire_verify.verify_req_bundle", wv.verify_req_bundle, "req_bundle", tv.IK_B, VERIFY_ERR),
    ("wire_verify.verify_res_bundle", wv.verify_res_bundle, "res_bundle", tv.IK_A, VERIFY_ERR),
    ("wire_verify.verify_ack_bundle", wv.verify_ack_bundle, "ack_bundle", tv.IK_A, VERIFY_ERR),
    ("wire_verify.verify_req_contact", wv.verify_req_contact, "req_contact", None, VERIFY_ERR),
    ("wire_verify.verify_res_contact", wv.verify_res_contact, "res_contact", tv.IK_A, VERIFY_ERR),
    ("wire_verify.verify_error", wv.verify_error, "error", tv.IK_A, VERIFY_ERR),
    ("wire_verify.verify_envelope", wv.verify_envelope, "envelope", None, VERIFY_ERR),
]

# Offsets of the flags byte per packet kind (None: ack/error/envelope handled by the generic path).
_FLAG_OFFSET = {"req_bundle": 106, "res_bundle": 66, "ack_bundle": 51, "envelope": 76}


def _rand_bytes(rng, n):
    return bytes(rng.getrandbits(8) for _ in range(n))


def _mutate_header(rng, pkt, kind):
    out = bytearray(pkt)
    choice = rng.randrange(4)
    if choice == 0 and len(out) > 1:
        out[1] = rng.getrandbits(8)                 # random type byte
    elif choice == 1 and len(out) > 0:
        out[0] = rng.getrandbits(8)                 # random version
    elif choice == 2 and kind in _FLAG_OFFSET and len(out) > _FLAG_OFFSET[kind]:
        out[_FLAG_OFFSET[kind]] = rng.getrandbits(8)  # random flags
    else:
        for off in (50, 66, 67):                    # count / ack_kind / sub-fields
            if off < len(out) and rng.random() < 0.5:
                out[off] = rng.getrandbits(8)
    return bytes(out)


def _make_input(rng, i, valid, kind):
    """One input for the packet kind; the strategy cycles with the index."""
    pkt = rng.choice(valid[kind])
    strategy = i % 8
    if strategy == 0:                               # random bytes, random length
        return _rand_bytes(rng, rng.choice((0, 1, 2, 3, rng.randrange(0, 300), rng.randrange(0, 4000))))
    if strategy == 1:                               # truncated valid packet
        return pkt[:rng.randrange(0, len(pkt))]
    if strategy == 2:                               # oversize
        extra = rng.choice((1, 7, 64, 4096, 65536, 200000))
        return pkt + _rand_bytes(rng, extra)
    if strategy == 3:                               # bit flips in a valid packet
        out = bytearray(pkt)
        for _ in range(rng.randrange(1, 4)):
            out[rng.randrange(len(out))] ^= 1 << rng.randrange(8)
        return bytes(out)
    if strategy == 4:                               # random type byte / version / flags
        return _mutate_header(rng, pkt, kind)
    if strategy == 5:                               # right (VER, type), random body of valid length
        return pkt[:2] + _rand_bytes(rng, len(pkt) - 2)
    if strategy == 6:                               # right length and header, flags/body randomized
        out = bytearray(pkt)
        for _ in range(rng.randrange(1, 6)):
            out[rng.randrange(2, len(out))] = rng.getrandbits(8)
        return bytes(out)
    return pkt                                      # the valid packet itself


def _make_extra(rng, extra):
    """The peer key: normally the right one, sometimes a random 32-byte key."""
    if extra is None:
        return ()
    if rng.random() < 0.15:
        return (_rand_bytes(rng, 32),)
    return (extra,)


def _first_tb_line(exc):
    tb = exc.__traceback__
    while tb is not None and tb.tb_next is not None:
        tb = tb.tb_next
    where = f"{tb.tb_frame.f_code.co_filename.rsplit(chr(92), 1)[-1]}:{tb.tb_lineno}" if tb else "?"
    return f"{type(exc).__name__}: {str(exc).splitlines()[0] if str(exc) else ''} (at {where})"


def fuzz_function(name, fn, kind, extra, allowed, n, valid):
    rng = random.Random(SEED)
    res = {"name": name, "inputs": 0, "accepted": 0, "rejected": {}, "unexpected": [],
           "slow": [], "max_time": 0.0, "growth": 0, "peak": 0}
    mem_base = None
    tracemalloc.reset_peak()
    for i in range(n):
        data = _make_input(rng, i, valid, kind)
        args = _make_extra(rng, extra)
        t0 = time.perf_counter()
        try:
            fn(data, *args)
            outcome = None
        except Exception as e:                      # noqa: BLE001 - classification is the point
            outcome = e
        dt = time.perf_counter() - t0
        res["inputs"] += 1
        res["max_time"] = max(res["max_time"], dt)
        if dt > TIME_LIMIT_S:
            res["slow"].append((data[:64].hex(), dt))
        if outcome is None:
            res["accepted"] += 1
        elif type(outcome) in allowed:
            key = type(outcome).__name__
            res["rejected"][key] = res["rejected"].get(key, 0) + 1
        else:
            res["unexpected"].append({
                "input_hex64": data[:64].hex(), "input_len": len(data),
                "type": type(outcome).__name__, "line": _first_tb_line(outcome)})
        if i == WARMUP - 1:
            gc.collect()
            mem_base = tracemalloc.get_traced_memory()[0]
    gc.collect()
    cur, peak = tracemalloc.get_traced_memory()
    res["growth"] = cur - (mem_base if mem_base is not None else cur)
    res["peak"] = peak
    return res


def run(n=INPUTS_PER_FUNCTION):
    """Fuzz every target n times; returns the list of per-function result dicts."""
    valid = _valid_packets()
    started_here = not tracemalloc.is_tracing()
    if started_here:
        tracemalloc.start()
    try:
        return [fuzz_function(name, fn, kind, extra, allowed, n, valid)
                for name, fn, kind, extra, allowed in TARGETS]
    finally:
        if started_here:
            tracemalloc.stop()


def failures(results):
    """Human-readable list of criteria violations."""
    out = []
    for r in results:
        for u in r["unexpected"]:
            out.append(f"{r['name']}: unexpected {u['type']} on input {u['input_hex64']}: {u['line']}")
        for h, dt in r["slow"]:
            out.append(f"{r['name']}: input {h} took {dt:.2f}s")
        if r["growth"] > GROWTH_LIMIT:
            out.append(f"{r['name']}: traced memory grew by {r['growth']} bytes")
    return out


def main():
    t0 = time.perf_counter()
    results = run(INPUTS_PER_FUNCTION)
    elapsed = time.perf_counter() - t0
    print(f"seed={SEED} inputs_per_function={INPUTS_PER_FUNCTION} time_limit_per_input={TIME_LIMIT_S}s")
    for r in results:
        rej = ", ".join(f"{k}={v}" for k, v in sorted(r["rejected"].items())) or "-"
        print(f"{r['name']}: inputs={r['inputs']} accepted={r['accepted']} rejected[{rej}] "
              f"unexpected={len(r['unexpected'])} slow={len(r['slow'])} "
              f"max_call={r['max_time'] * 1000:.1f}ms mem_growth={r['growth']}B peak={r['peak'] / 1024:.0f}KiB")
        for u in r["unexpected"][:5]:
            print(f"  UNEXPECTED {u['type']} len={u['input_len']} input[:64]={u['input_hex64']}")
            print(f"    {u['line']}")
    total = sum(r["inputs"] for r in results)
    print(f"total inputs={total} time={elapsed:.1f}s peak_memory={max(r['peak'] for r in results) / 1024:.0f}KiB")
    bad = failures(results)
    for line in bad:
        print("FAIL:", line)
    print("RESULT:", "FAIL" if bad else "OK")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
