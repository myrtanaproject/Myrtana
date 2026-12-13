"""Generator of vectors/password_nfc_kek.txt: storage.normalize_password / storage.derive_kek.

argv[1]: directory with a copy of crypto\v2 modules; argv[2]: output file (ASCII, LF).
Inputs are written as code points (U+XXXX), so the file is ASCII and unambiguous.
"""
import importlib.metadata
import sys
import unicodedata

sys.path.insert(0, sys.argv[1])

import storage  # noqa: E402

SALT = bytes(range(16))

# (group, input string); every input of one group has the same NFC form.
CASES = [
    (0, "café"),            # e-acute precomposed (NFC)
    (0, "café"),           # e + COMBINING ACUTE ACCENT (NFD)
    (1, "пароль-тест-й"),        # Cyrillic, NFC
    (1, "пароль-тест-й"),  # short i as i + U+0306
    (2, "Å"),               # A-ring precomposed
    (2, "Å"),              # A + COMBINING RING ABOVE
    (2, "Å"),               # ANGSTROM SIGN (singleton -> U+00C5)
    (3, "́"),               # a lone combining mark: stays as is, not empty
]


def cps(s):
    return " ".join(f"U+{ord(c):04X}" for c in s)


out = [
    "# storage.normalize_password / storage.derive_kek (NFC, UTF-8, Argon2id m=65536 t=3 p=4 v=0x13)",
    f"# Python {sys.version.split()[0]}, unicodedata {unicodedata.unidata_version}, "
    f"argon2-cffi {importlib.metadata.version('argon2-cffi')}",
    "# case.<n>.input: code points; .group: inputs of one group are NFC-equivalent;",
    "# .nfc_utf8: normalize_password(input); .kek: derive_kek(input, salt)",
    f"salt = {SALT.hex()}",
]
by_group = {}
for n, (g, s) in enumerate(CASES):
    norm = storage.normalize_password(s)
    assert norm == unicodedata.normalize("NFC", s).encode("utf-8")
    kek = storage.derive_kek(s, SALT)
    prev = by_group.setdefault(g, (norm, kek))
    assert prev == (norm, kek), n
    out += [
        f"case.{n}.input = {cps(s)}",
        f"case.{n}.group = {g}",
        f"case.{n}.nfc_utf8 = {norm.hex()}",
        f"case.{n}.kek = {kek.hex()}",
    ]
assert len({k for _, k in by_group.values()}) == len(by_group)
assert CASES[0][1] != CASES[1][1] and CASES[4][1] != CASES[6][1]

for bad, msg in (("", "password: empty"), ("\ud800", "password: cannot be encoded as UTF-8"),
                 (b"pw", "password: expected a str, not bytes")):
    try:
        storage.normalize_password(bad)
    except ValueError as e:
        assert str(e) == msg, (str(e), msg)
    else:
        raise AssertionError(msg)

with open(sys.argv[2], "w", encoding="ascii", newline="\n") as fh:
    fh.write("\n".join(out) + "\n")
print(len(out), "lines")
