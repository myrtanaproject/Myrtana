"""Check of the chain seed -> expanded -> public -> address against the official Tor files.

Run from crypto\\v2:  python -m unittest test_vectors_tor -v

Sources (stored locally in vectors\\, SHA-256 pinned below; nothing is taken
from the network, tor.exe is not started):
  * ed25519_vectors.inc  — ED25519_SECRET_KEYS / ED25519_EXPANDED_SECRET_KEYS /
    ED25519_PUBLIC_KEYS (10 triples, of which 8 are distinct);
  * test_hs_common.c     — pubkey_hex / test_addr (test_build_address) and the pair
    pubkey_hex / seckey_hex (lines about 1538-1542);
  * hs_build_address.py  — a Tor script that prints the address for an embedded PUBKEY.

The key and address values are not written into the test: they are parsed from these files
at run time. The input of our function derive.onion_expanded_secret is onion_seed;
here the seed from the .inc (ED25519_SECRET_KEYS[i]) is substituted in its place.
The link "master seed -> onion_seed" (HKDF with Myrtana labels) is not covered by the official
Tor vectors and is not checked here.
"""

import base64
import hashlib
import os
import re
import struct
import subprocess
import sys
import tempfile
import unittest

import derive
import ed25519_strict as ed

HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS = os.path.join(HERE, "vectors")
INC_PATH = os.path.join(VECTORS, "ed25519_vectors.inc")
SCRIPT_PATH = os.path.join(VECTORS, "hs_build_address.py")
HS_COMMON_PATH = os.path.join(VECTORS, "test_hs_common.c")

PINNED_SHA256 = {
    INC_PATH: "43697F2F93A61B0863779C19A86A01960E643C731DD6AF7A40C5DFC3ED9533A0",
    SCRIPT_PATH: "F4065D8A72C4ED86D723CF80672BDAD0338430ACBAD265182A4A8F0FAAAABD68",
    HS_COMMON_PATH: "881DCF675FFF70135DE671618BAD17DB42574A5B958BFA12581C452644B4BD16",
}


def _read(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def _text(path: str) -> str:
    return _read(path).decode("utf-8")


def _c_string_array(text: str, name: str) -> list[bytes]:
    """Elements of the array `static const char *NAME[] = { "..", ".." ".." , };`.

    Adjacent string literals without a comma are concatenated, as in C."""
    m = re.search(r"\b" + re.escape(name) + r"\[\]\s*=\s*\{(.*?)\};", text, re.S)
    if m is None:
        raise AssertionError(f"no array {name} in .inc")
    items = []
    for chunk in m.group(1).split(","):
        parts = re.findall(r'"([0-9a-fA-F]*)"', chunk)
        if parts:
            items.append(bytes.fromhex("".join(parts)))
    return items


def _c_hex_after(text: str, pos: int) -> bytes:
    """Concatenated hex literals from position pos up to the nearest `;`."""
    end = text.index(";", pos)
    return bytes.fromhex("".join(re.findall(r'"([0-9a-fA-F]+)"', text[pos:end])))


def reference_address(pubkey: bytes) -> str:
    """A copy of the logic of vectors\\hs_build_address.py (lines 32, 41-49) for
    an arbitrary key; the script itself is not changed and not imported."""
    prefix = ".onion checksum".encode()
    version = 3
    data = struct.pack("15s32sb", prefix, pubkey, version)
    checksum = hashlib.sha3_256(data).digest()
    address = struct.pack("!32s2sb", pubkey, checksum, version)
    return base64.b32encode(address).decode().lower()


def run_script() -> str:
    """Output of hs_build_address.py: isolated mode, absolute path, no
    arguments, cwd — a temporary directory (not vectors)."""
    with tempfile.TemporaryDirectory() as cwd:
        proc = subprocess.run(
            [sys.executable, "-I", SCRIPT_PATH],
            cwd=cwd, capture_output=True, text=True, timeout=60, check=False,
        )
    if proc.returncode != 0:
        raise AssertionError(f"script exited with code {proc.returncode}: {proc.stderr!r}")
    return proc.stdout.strip()


class VectorFilesPinned(unittest.TestCase):
    def test_sha256_of_vector_files(self):
        for path, expected in PINNED_SHA256.items():
            with self.subTest(file=os.path.basename(path)):
                self.assertEqual(hashlib.sha256(_read(path)).hexdigest().upper(), expected)


class SeedToExpandedToPublic(unittest.TestCase):
    """ed25519_vectors.inc: seed -> expanded -> public."""

    @classmethod
    def setUpClass(cls):
        text = _text(INC_PATH)
        cls.seeds = _c_string_array(text, "ED25519_SECRET_KEYS")
        cls.expanded = _c_string_array(text, "ED25519_EXPANDED_SECRET_KEYS")
        cls.public = _c_string_array(text, "ED25519_PUBLIC_KEYS")

    def test_vector_shape(self):
        self.assertEqual(len(self.seeds), 10)
        self.assertEqual(len(self.expanded), 10)
        self.assertEqual(len(self.public), 10)
        self.assertTrue(all(len(s) == 32 for s in self.seeds))
        self.assertTrue(all(len(e) == 64 for e in self.expanded))
        self.assertTrue(all(len(p) == 32 for p in self.public))
        self.assertEqual(len(set(self.seeds)), 8)  # the last three lines are the same

    def test_expanded_matches_inc(self):
        for i, (seed, expected) in enumerate(zip(self.seeds, self.expanded)):
            with self.subTest(index=i):
                self.assertEqual(derive.onion_expanded_secret(seed).hex(), expected.hex())

    def test_public_matches_inc(self):
        for i, (seed, expected) in enumerate(zip(self.seeds, self.public)):
            with self.subTest(index=i):
                expanded = derive.onion_expanded_secret(seed)
                self.assertEqual(ed.public_from_scalar(expanded[:32]).hex(), expected.hex())
                self.assertEqual(ed.public_from_seed(seed).hex(), expected.hex())

    def test_public_from_inc_expanded_scalar(self):
        """The expanded -> public link separately: the scalar is taken from the .inc, not from our expansion."""
        for i, (expanded, expected) in enumerate(zip(self.expanded, self.public)):
            with self.subTest(index=i):
                self.assertEqual(ed.public_from_scalar(expanded[:32]).hex(), expected.hex())

    def test_address_of_inc_public_keys_matches_script_logic(self):
        """There are no addresses in the .inc: our function is checked against a copy of the script's logic."""
        for i, pub in enumerate(self.public):
            with self.subTest(index=i):
                addr = derive.onion_address(pub)
                self.assertEqual(addr, reference_address(pub) + ".onion")
                self.assertEqual(derive.onion_pubkey_from_address(addr), pub)


class AddressFromOfficialTest(unittest.TestCase):
    """test_hs_common.c and hs_build_address.py: public -> address."""

    @classmethod
    def setUpClass(cls):
        c = _text(HS_COMMON_PATH)
        start = c.index("test_build_address(void *arg)")
        cls.c_pubkey = _c_hex_after(c, c.index("char pubkey_hex[] =", start))
        m = re.compile(r'static const char \*test_addr =\s*"([a-z2-7]+)";').search(c, start)
        if m is None:
            raise AssertionError("no test_addr in test_hs_common.c")
        cls.c_test_addr = m.group(1)
        cls.c_text = c

        m = re.search(r'^PUBKEY_STRING = "([0-9a-f]{64})"$', _text(SCRIPT_PATH), re.M)
        if m is None:
            raise AssertionError("no PUBKEY_STRING in hs_build_address.py")
        cls.script_pubkey = bytes.fromhex(m.group(1))

    def test_c_pubkey_is_the_script_pubkey(self):
        self.assertEqual(len(self.c_pubkey), 32)
        self.assertEqual(self.c_pubkey, self.script_pubkey)

    def test_address_matches_test_addr(self):
        self.assertEqual(len(self.c_test_addr), 56)
        self.assertEqual(derive.onion_address(self.c_pubkey), self.c_test_addr + ".onion")

    def test_test_addr_parses_back_to_pubkey(self):
        self.assertEqual(derive.onion_pubkey_from_address(self.c_test_addr + ".onion"), self.c_pubkey)

    def test_address_matches_script_output(self):
        out = run_script()
        self.assertEqual(derive.onion_address(self.script_pubkey), out + ".onion")

    def test_script_output_matches_test_addr_and_logic_copy(self):
        out = run_script()
        self.assertEqual(out, self.c_test_addr)
        self.assertEqual(reference_address(self.script_pubkey), out)

    def test_mock_file_address_in_c(self):
        """The same address in mock_write_str_to_file (line about 104), with the suffix."""
        self.assertIn('"' + derive.onion_address(self.c_pubkey) + '\\n"', self.c_text)

    def test_seckey_to_pubkey_pair_in_c(self):
        """The pair pubkey_hex / seckey_hex (lines about 1538-1542): seckey is the 64-byte
        expanded key, PUBKEY = B * seckey[0..31]."""
        c = self.c_text
        pos = c.index("const char pubkey_hex[] =")
        pub = _c_hex_after(c, pos)
        sec = _c_hex_after(c, c.index("const char seckey_hex[] =", pos))
        self.assertEqual(len(pub), 32)
        self.assertEqual(len(sec), 64)
        self.assertEqual(ed.public_from_scalar(sec[:32]).hex(), pub.hex())
        self.assertEqual(derive.onion_address(pub), reference_address(pub) + ".onion")


if __name__ == "__main__":
    unittest.main()
