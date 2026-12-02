"""PoW defence of the onion service in ADD_ONION, without tor and without network.

The command is built by tor_control.build_add_onion_command and sent raw by TorNode.publish
(stem 1.8 cannot pass PoWDefensesEnabled / PoWQueueRate / PoWQueueBurst).

Run from crypto\\v2:  python -B -m unittest test_b2_tor_pow -v
"""

import base64
import unittest

from stem.response import ControlMessage

import derive
import tor_control
from tor_control import TorError

SEED = bytes(range(64))
POW = "PoWDefensesEnabled=1 PoWQueueRate=250 PoWQueueBurst=2500"


def _reply(text):
    return ControlMessage.from_str(text, normalize=True)


class _FakeCtl:
    """Records the raw commands; answers with the given reply text."""

    def __init__(self, reply=None, exc=None):
        self.reply = reply
        self.exc = exc
        self.sent = []

    def msg(self, command):
        self.sent.append(command)
        if self.exc is not None:
            raise self.exc
        return _reply(self.reply)


def _node(ctl):
    node = tor_control.TorNode(SEED)
    node._ctl = ctl
    return node


class PowConstantsTests(unittest.TestCase):
    def test_values(self):
        self.assertIs(tor_control.POW_DEFENSES_ENABLED, True)
        self.assertEqual(tor_control.POW_QUEUE_RATE, 250)
        self.assertEqual(tor_control.POW_QUEUE_BURST, 2500)
        self.assertGreaterEqual(tor_control.POW_QUEUE_BURST, tor_control.POW_QUEUE_RATE)

    def test_default_args(self):
        self.assertEqual(tor_control.pow_add_onion_args(),
                         ["PoWDefensesEnabled=1", "PoWQueueRate=250", "PoWQueueBurst=2500"])

    def test_disabled_gives_no_args(self):
        self.assertEqual(tor_control.pow_add_onion_args(enabled=False), [])

    def test_burst_equal_to_rate_and_upper_bound_allowed(self):
        self.assertEqual(tor_control.pow_add_onion_args(rate=7, burst=7)[1:],
                         ["PoWQueueRate=7", "PoWQueueBurst=7"])
        top = tor_control.POW_QUEUE_MAX
        self.assertEqual(tor_control.pow_add_onion_args(rate=top, burst=top)[2],
                         f"PoWQueueBurst={top}")


class PowValidationTests(unittest.TestCase):
    def _bad(self, word, **kw):
        with self.assertRaises(TorError) as cm:
            tor_control.pow_add_onion_args(**kw)
        self.assertIn("PoW setting is not valid", str(cm.exception))
        self.assertIn(word, str(cm.exception))

    def test_burst_below_rate_refused(self):
        self._bad("PoWQueueBurst must be >= PoWQueueRate", rate=2500, burst=250)

    def test_rate_not_valid(self):
        for value in (0, -1, "250", 2.5, True, [250],tor_control.POW_QUEUE_MAX + 1):
            with self.subTest(value=value):
                self._bad("PoWQueueRate", rate=value, burst=tor_control.POW_QUEUE_MAX)

    def test_burst_not_valid(self):
        for value in (0, "2500", 2500.0, False, tor_control.POW_QUEUE_MAX + 1):
            with self.subTest(value=value):
                self._bad("PoWQueueBurst", rate=1, burst=value)

    def test_enabled_not_bool(self):
        for value in (1, 2, "1"):
            with self.subTest(value=value):
                self._bad("PoWDefensesEnabled", enabled=value)

    def test_publish_does_not_send_invalid_pow(self):
        ctl = _FakeCtl("250-ServiceID=x\r\n250 OK\r\n")
        node = _node(ctl)
        orig = tor_control.POW_QUEUE_BURST
        tor_control.POW_QUEUE_BURST = 1
        try:
            with self.assertRaises(TorError):
                node.publish()
        finally:
            tor_control.POW_QUEUE_BURST = orig
        self.assertEqual(ctl.sent, [])


class AddOnionCommandTests(unittest.TestCase):
    def test_command_has_pow_after_ports_not_in_flags(self):
        cmd = tor_control.build_add_onion_command("KEY+/=", {80: "127.0.0.1:1234"})
        self.assertEqual(cmd, "ADD_ONION ED25519-V3:KEY+/= Flags=DiscardPK "
                              "Port=80,127.0.0.1:1234 " + POW)
        self.assertTrue(cmd.endswith(" " + POW))
        flags = [a for a in cmd.split() if a.startswith("Flags=")]
        self.assertEqual(flags, ["Flags=DiscardPK"])
        self.assertNotIn("PoW", flags[0])
        self.assertLess(cmd.index("Port="), cmd.index("PoWDefensesEnabled="))

    def test_command_without_pow_matches_stem_form(self):
        # the form stem's create_ephemeral_hidden_service(..., discard_key=True) sends
        cmd = tor_control.build_add_onion_command("K", {80: "127.0.0.1:1", 81: "127.0.0.1:2"},
                                                  pow_args=[])
        self.assertEqual(cmd, "ADD_ONION ED25519-V3:K Flags=DiscardPK "
                              "Port=80,127.0.0.1:1 Port=81,127.0.0.1:2")

    def test_bad_ports_refused_without_key(self):
        for ports in ({}, None, {80: "127.0.0.1:1 Flags=Detach"}, {80: "a\r\nb"},
                      {0: "127.0.0.1:1"}, {"80": "127.0.0.1:1"}, {80: 1}):
            with self.subTest(ports=ports):
                with self.assertRaises(TorError) as cm:
                    tor_control.build_add_onion_command("SECRETKEY", ports)
                self.assertNotIn("SECRETKEY", str(cm.exception))

    def test_bad_key_refused(self):
        with self.assertRaises(TorError) as cm:
            tor_control.build_add_onion_command("SEC RET", {80: "127.0.0.1:1"})
        self.assertNotIn("SEC RET", str(cm.exception))


class PublishTests(unittest.TestCase):
    def setUp(self):
        keys = derive.derive_from_master_seed(SEED)
        self.sid = keys.onion_address[: -len(".onion")]
        self.key = base64.b64encode(keys.onion_expanded_secret).decode("ascii")

    def test_publish_sends_pow_and_returns_service_id(self):
        ctl = _FakeCtl(f"250-ServiceID={self.sid}\r\n250 OK\r\n")
        node = _node(ctl)
        self.assertEqual(node.publish({80: "127.0.0.1:5555"}), self.sid)
        self.assertEqual(ctl.sent, [f"ADD_ONION ED25519-V3:{self.key} Flags=DiscardPK "
                                    f"Port=80,127.0.0.1:5555 {POW}"])
        self.assertEqual(node._service_ids, [self.sid])

    def test_publish_default_port(self):
        ctl = _FakeCtl(f"250-ServiceID={self.sid}\r\n250 OK\r\n")
        _node(ctl).publish()
        self.assertIn(" Port=80,127.0.0.1:1 ", ctl.sent[0])

    def test_reply_with_private_key_parsed_as_before(self):
        r = tor_control.parse_add_onion_response(_reply(
            f"250-ServiceID={self.sid}\r\n250-PrivateKey=ED25519-V3:abc+/=\r\n250 OK\r\n"))
        self.assertEqual(r.service_id, self.sid)
        self.assertEqual(r.private_key_type, "ED25519-V3")
        self.assertEqual(r.private_key, "abc+/=")

    def test_refusal_is_tor_error_without_secrets(self):
        ctl = _FakeCtl("512 Invalid PoWQueueRate\r\n")
        node = _node(ctl)
        with self.assertRaises(TorError) as cm:
            node.publish()
        text = str(cm.exception)
        self.assertIn("refused ADD_ONION", text)
        self.assertIn("512", text)
        self.assertNotIn(self.key, text)
        self.assertNotIn(self.sid, text)
        self.assertEqual(node._service_ids, [])

    def test_reply_without_service_id_refused(self):
        for text in ("250 OK\r\n", f"250-Foo={self.sid}\r\n250 OK\r\n"):
            with self.subTest(text=text):
                with self.assertRaises(TorError) as cm:
                    _node(_FakeCtl(text)).publish()
                self.assertNotIn(self.sid, str(cm.exception))

    def test_control_port_error_is_tor_error(self):
        import stem
        with self.assertRaises(TorError) as cm:
            _node(_FakeCtl(exc=stem.SocketClosed("closed"))).publish()
        self.assertNotIn(self.key, str(cm.exception))

    def test_address_mismatch_still_refused(self):
        other = "a" * 56
        with self.assertRaises(TorError) as cm:
            _node(_FakeCtl(f"250-ServiceID={other}\r\n250 OK\r\n")).publish()
        self.assertIn("does not match", str(cm.exception))
        self.assertNotIn(other, str(cm.exception))

    def test_not_started(self):
        with self.assertRaises(TorError):
            tor_control.TorNode(SEED).publish()


if __name__ == "__main__":
    unittest.main()
