"""Safety Number for out-of-band verification (protocol-v2.md, section 10).

Input: two public Identity Keys of 32 bytes each. The IKs are sorted byte by byte (min, max), then
PBKDF2-HMAC-SHA512(password = IK_1 || IK_2, salt = "MyrtanaFingerprint", 5200 iterations, 60 bytes).
Every 5 bytes of DK form a uint40 BE, mod 100000, five digits; 12 blocks give 60 digits.

The comparison is manual: the user compares two strings over a channel other than the network and confirms
(section 10, section 15). confirm_manually() only checks the entered match; the decision is made by a person.
"""

import hashlib
import hmac

IK_LEN = 32
SALT = b"MyrtanaFingerprint"
ITERATIONS = 5200
DK_LEN = 60
BLOCKS = 12
DIGITS_LEN = 60


def _check_ik(ik) -> bytes:
    if not isinstance(ik, (bytes, bytearray)) or len(ik) != IK_LEN:
        raise ValueError("Identity Key must be exactly %d bytes" % IK_LEN)
    return bytes(ik)


def safety_number_digits(ik_a: bytes, ik_b: bytes) -> str:
    """60 decimal digits. Symmetric: safety_number_digits(a, b) == safety_number_digits(b, a)."""
    a, b = _check_ik(ik_a), _check_ik(ik_b)
    ik1, ik2 = (a, b) if a <= b else (b, a)
    dk = hashlib.pbkdf2_hmac("sha512", ik1 + ik2, SALT, ITERATIONS, dklen=DK_LEN)
    out = []
    for i in range(BLOCKS):
        val = int.from_bytes(dk[5 * i: 5 * i + 5], "big")
        out.append("%05d" % (val % 100000))
    return "".join(out)


def format_for_display(digits: str) -> str:
    """Groups of five digits separated by spaces — for display only; the string of digits is compared."""
    if len(digits) != DIGITS_LEN or not digits.isdigit():
        raise ValueError("60 digits expected")
    return " ".join(digits[i: i + 5] for i in range(0, DIGITS_LEN, 5))


def confirm_manually(expected_digits: str, typed: str) -> bool:
    """The entered text matches the fingerprint. Spaces are ignored, nothing else is."""
    norm = typed.replace(" ", "")
    if len(norm) != DIGITS_LEN or not norm.isdigit() or not norm.isascii():
        return False
    return hmac.compare_digest(norm, expected_digits)
