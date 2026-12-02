"""Argon2id checks for the KEK (argon2-cffi, RFC 9106, m=65536 KiB, t=3, p=4).

Run from crypto\\v2:  .venv\\Scripts\\python.exe -m unittest test_argon2_kat -v

Limitation: the official RFC 9106 vector (Argon2id, version 0x13) sets both the secret (K) and the
associated data (AD). The argon2-cffi API (hash_secret_raw) has no such parameters, so the full KAT
per RFC 9106 is not built here. Checked: output length, determinism, dependence on the salt and the
password, and acceptance of the KEK parameters (section 17.1). The full RFC 9106 vector is checked by Rfc9106Kat.

If argon2-cffi is not installed, the tests fail with an explicit reason (they are not skipped).
"""

import unittest

try:
    from argon2.low_level import Type, hash_secret_raw
    import argon2 as _argon2
    HAVE_ARGON2 = True
    SKIP_REASON = ""
except ImportError as e:  # package not installed in .venv
    HAVE_ARGON2 = False
    SKIP_REASON = f"argon2-cffi is not installed in .venv: {e}"

# The KEK parameters (section 17.1 of the specification).
M_KIB = 65536
T = 3
P = 4
KEY_LEN = 32
SALT_LEN = 16

class Argon2idKek(unittest.TestCase):
    def setUp(self):
        # A missing argon2-cffi is a failure, not a silent skip.
        if not HAVE_ARGON2:
            self.fail(SKIP_REASON)

    def _kek(self, password: bytes, salt: bytes) -> bytes:
        return hash_secret_raw(
            secret=password, salt=salt, time_cost=T, memory_cost=M_KIB, parallelism=P,
            hash_len=KEY_LEN, type=Type.ID, version=0x13)

    def test_output_length(self):
        self.assertEqual(len(self._kek(b"pw", b"\x01" * SALT_LEN)), KEY_LEN)

    def test_deterministic(self):
        salt = bytes(range(SALT_LEN))
        self.assertEqual(self._kek(b"pw", salt), self._kek(b"pw", salt))

    def test_salt_and_password_change_the_key(self):
        salt = bytes(range(SALT_LEN))
        k = self._kek(b"pw", salt)
        self.assertNotEqual(k, self._kek(b"pw", bytes(SALT_LEN)))
        self.assertNotEqual(k, self._kek(b"pW", salt))

    def test_owner_parameters_are_accepted(self):
        """The KEK parameters: type ID, version 0x13 — the library does not reject them."""
        self.assertEqual(Type.ID.name, "ID")
        self.assertEqual(len(self._kek(b"", b"\x00" * SALT_LEN)), KEY_LEN)

try:
    import _argon2_cffi_bindings as _bind
    HAVE_BINDINGS = True
except ImportError:
    HAVE_BINDINGS = False


class Rfc9106Kat(unittest.TestCase):
    """The official RFC 9106 vector, section 5.3 (Argon2id, version 0x13): with secret (K) and
    associated data (AD). The call is the low-level argon2_ctx from argon2-cffi-bindings 26.2.0,
    which has the secret and ad fields. The tag 0d640df5…e659 was taken from RFC 9106 and matches
    the library output (the RFC itself is not stored in the project)."""

    def setUp(self):
        # A missing binding is a failure, not a silent skip.
        if not HAVE_BINDINGS:
            self.fail("argon2-cffi-bindings is not installed in .venv")

    def test_rfc9106_argon2id_vector(self):
        ffi, lib = _bind.ffi, _bind.lib
        pwd = b"\x01" * 32
        salt = b"\x02" * 16
        secret = b"\x03" * 8
        ad = b"\x04" * 12
        out = ffi.new("uint8_t[]", 32)
        ctx = ffi.new("argon2_context *")
        ctx.out = out
        ctx.outlen = 32
        pwd_buf = ffi.new("uint8_t[]", pwd)  # keep references: otherwise the buffer may be freed before the call
        ctx.pwd = pwd_buf
        ctx.pwdlen = len(pwd)
        salt_buf = ffi.new("uint8_t[]", salt)
        ctx.salt = salt_buf
        ctx.saltlen = len(salt)
        secret_buf = ffi.new("uint8_t[]", secret)
        ctx.secret = secret_buf
        ctx.secretlen = len(secret)
        ad_buf = ffi.new("uint8_t[]", ad)
        ctx.ad = ad_buf
        ctx.adlen = len(ad)
        ctx.t_cost = 3
        ctx.m_cost = 32
        ctx.lanes = 4
        ctx.threads = 4
        ctx.version = 0x13
        ctx.allocate_cbk = ffi.NULL
        ctx.free_cbk = ffi.NULL
        ctx.flags = lib.ARGON2_DEFAULT_FLAGS
        rv = lib.argon2_ctx(ctx, lib.Argon2_id)
        self.assertEqual(rv, lib.ARGON2_OK)
        self.assertEqual(bytes(ffi.buffer(out, 32)).hex(),
                         "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")

if __name__ == "__main__":
    unittest.main()
