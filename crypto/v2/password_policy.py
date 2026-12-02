"""Node password policy.

There is one rule: the password must be at least 12 characters long. The length is the number of Unicode
characters after NFC normalization. There are no other requirements. The rejection text is one: REJECT_TEXT.

The check is hooked in when a node is created and when the password is changed (there is no password change
in v2 yet). This module contains only the check function.
"""

import unicodedata

MIN_CHARS = 12

REJECT_TEXT = "The password must be at least 12 characters long."   # English only


class PasswordPolicyError(ValueError):
    """Password does not pass the policy. The text is only REJECT_TEXT."""

    def __init__(self):
        super().__init__(REJECT_TEXT)


def check_password(password) -> None:
    """Raises PasswordPolicyError if the password does not pass the policy; otherwise returns None silently."""
    if not isinstance(password, str):
        raise PasswordPolicyError()
    text = unicodedata.normalize("NFC", password)
    if len(text) < MIN_CHARS:
        raise PasswordPolicyError()
