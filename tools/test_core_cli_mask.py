"""Pre-audit I4: core_cli.py masks sensitive reply fields by default; --show-secrets prints them.
No real channel: a fake client.
Run from tools: ..\\crypto\\v2\\.venv\\Scripts\\python.exe -B -m unittest test_core_cli_mask
"""

import io
import json
import unittest

import core_cli

MNEMONIC = "alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima"
TEXT = "MARKER-MESSAGE-TEXT-I4"


class _Fake:
    def __init__(self, reply):
        self.reply = reply

    def __call__(self, pipe):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def call(self, cmd, **args):
        return self.reply


def run(argv, reply):
    out, err = io.StringIO(), io.StringIO()
    code = core_cli.main(argv, client_factory=_Fake(reply), prompt=lambda t: "x",
                         out=out, err=err)
    return code, out.getvalue(), err.getvalue()


class MaskTests(unittest.TestCase):
    def test_mnemonic_hidden_by_default(self):
        code, out, err = run(["create_node", "--secret", "password"],
                             {"ok": True, "mnemonic": MNEMONIC, "warning": "W"})
        self.assertEqual(code, 0)
        self.assertNotIn("alpha", out + err)
        self.assertEqual(json.loads(out), {"ok": True, "mnemonic": core_cli.MASK, "warning": "W"})

    def test_message_text_hidden_by_default(self):
        code, out, err = run(["message_get", "contact=ab"], {"ok": True, "text": TEXT})
        self.assertEqual(code, 0)
        self.assertNotIn(TEXT, out + err)
        self.assertEqual(json.loads(out)["text"], core_cli.MASK)

    def test_nested_fields_hidden(self):
        reply = {"ok": True, "items": [{"text": TEXT, "id": 1}], "x": {"mnemonic": MNEMONIC}}
        _code, out, _err = run(["messages_list"], reply)
        self.assertNotIn(TEXT, out)
        self.assertNotIn("alpha", out)
        self.assertEqual(json.loads(out)["items"][0]["id"], 1)

    def test_show_secrets_flag_prints_values(self):
        code, out, _err = run(["--show-secrets", "message_get", "contact=ab"],
                              {"ok": True, "text": TEXT})
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out), {"ok": True, "text": TEXT})

    def test_flag_off_by_default(self):
        self.assertFalse(core_cli._parser().parse_args(["ping"]).show_secrets)

    def test_mask_reply_does_not_change_input(self):
        reply = {"ok": True, "text": TEXT}
        core_cli.mask_reply(reply)
        self.assertEqual(reply["text"], TEXT)


if __name__ == "__main__":
    unittest.main()
