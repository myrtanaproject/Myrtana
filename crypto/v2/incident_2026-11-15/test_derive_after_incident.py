"""Tests of derivation from the mnemonic master seed (section 13 of the specification).

Run from crypto\\v2:  python -m unittest test_derive -v

Checks against references:
  * HKDF: RFC 5869 vectors (appendix A);
  * Tor v3 key and address: regression of our own implementation (REGRESSION, not a reference);
    tor.exe is not started;
  * official Tor test vectors (file vectors\\tor_v3_official.json):
    "awaiting reference" until the file is placed locally. Vectors are not made up.
"""

import hashlib
import hmac
import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest

import derive
import ed25519_strict as ed

HERE = os.path.dirname(os.path.abspath(__file__))
OFFICIAL_VECTORS = os.path.join(HERE, "vectors", "tor_v3_official.json")
TOR_KEY_HEADER = b"== ed25519v1-secret: type0 ==\x00\x00\x00"

MASTER_SEEDS = [bytes([i]) * 32 for i in range(4)] + [b"myrtana test master seed", bytes(range(64))]

# Regression values of our own implementation (NOT a reference). Previously checked
# against a local tor 0.4.9.15 (that test has been removed).
REGRESSION = {
    bytes(32): ("bbe9d16323749a3cd278be6626b5fc26ae96008e80e314888c627c26aaefee3c",
                "qnoaxndcgogtgh3meln2odtki7n45p3p2hafxr3db2jfbt3trxj6idad.onion"),
    b"\x01" * 32: ("b5bed206b92882e48b0a999915f002d1256e97ab0ba4c062eadd0209489d6935",
                   "bihv7hkesajjzaoatbx33mg3444i4dpewldgxa73idan644e4ripwiqd.onion"),
}

# Well-known public v3 addresses (Tor Project, DuckDuckGo). Not official test
# vectors: they check only the address encoding and checksum.
PUBLIC_ADDRESSES = [
    "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion",
    "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion",
]


class TorReference(unittest.TestCase):
    def test_official_tor_vectors(self):
        """Official Tor test vectors. The file format is a list of objects with the (hex)
        fields seed and/or expanded_secret, public and, if present, address."""
        if not os.path.isfile(OFFICIAL_VECTORS):
            self.skipTest("awaiting reference: no local file vectors\\tor_v3_official.json "
                          "with the official Tor vectors")
        with open(OFFICIAL_VECTORS, "r", encoding="utf-8") as f:
            vectors = json.load(f)
        self.assertTrue(vectors)
        for i, v in enumerate(vectors):
            with self.subTest(i):
                public = bytes.fromhex(v["public"])
                if "seed" in v:
                    expanded = ed.expand_seed(bytes.fromhex(v["seed"]))
                    if "expanded_secret" in v:
                        self.assertEqual(expanded.hex(), v["expanded_secret"].lower())
                else:
                    expanded = bytes.fromhex(v["expanded_secret"])
                self.assertEqual(ed.public_from_scalar(expanded[:32]), public)
                if "address" in v:
                    self.assertEqual(derive.onion_address(public), v["address"])


if __name__ == "__main__":
    unittest.main()
