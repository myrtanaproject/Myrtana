"""Node password policy (password_policy). Run from crypto\\v2:  python -m unittest test_b2_password -v"""

import unittest

import password_policy as pp


class PasswordPolicyTests(unittest.TestCase):
    def assertRejected(self, value):
        with self.assertRaises(pp.PasswordPolicyError) as cm:
            pp.check_password(value)
        self.assertEqual(str(cm.exception), pp.REJECT_TEXT)

    def test_eleven_characters_rejected(self):
        self.assertRejected("abcdefghijk")  # 11 Latin characters

    def test_twelve_characters_accepted(self):
        pp.check_password("abcdefghijkl")  # 12 characters

    def test_min_chars_constant(self):
        self.assertEqual(pp.MIN_CHARS, 12)

    def test_reject_text_exact(self):
        self.assertEqual(pp.REJECT_TEXT, "The password must be at least 12 characters long.")
        with self.assertRaises(pp.PasswordPolicyError) as cm:
            pp.check_password("abcdefghijk")
        self.assertEqual(str(cm.exception), "The password must be at least 12 characters long.")

    def test_error_is_value_error(self):
        self.assertTrue(issubclass(pp.PasswordPolicyError, ValueError))

    def test_short_phrase_rejected(self):
        # a phrase of words no longer grants the right to a short password
        self.assertRejected("a b c d")  # 7 characters, 4 words

    def test_common_password_accepted_by_length(self):
        # there is no list of common passwords: the rule is by length only
        pp.check_password("password1234")  # 12 characters

    def test_non_string_rejected(self):
        for bad in (None, 123456789012, b"abcdefghijklmnop"):
            with self.subTest(value=type(bad).__name__):
                with self.assertRaises(pp.PasswordPolicyError):
                    pp.check_password(bad)

    def test_error_text_does_not_contain_password(self):
        secret = "secret-7"  # 8 characters: rejection by length
        with self.assertRaises(pp.PasswordPolicyError) as cm:
            pp.check_password(secret)
        self.assertNotIn(secret, str(cm.exception))

    def test_nfc_decomposed_counts_as_eleven(self):
        # U+0435 + U+0301 repeated 11 times: 22 code points, after NFC — 11 characters
        decomposed = "\u0435̈" * 11
        self.assertRejected(decomposed)

    def test_nfc_composed_twelve_accepted(self):
        pp.check_password("é" * 12)  # 12 characters in NFC


if __name__ == "__main__":
    unittest.main()
