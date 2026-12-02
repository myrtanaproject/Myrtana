""" tests: pure parts of the new-message notice in myrtana_app (no Tk root).

The first-poll baseline lives in NotifyPoller, not in new_incoming_ids, so only the
pure function is tested here (an empty seen set returns all IN ids).
"""
import re
import unittest

import myrtana_app as app

CYRILLIC = re.compile("[\u0410-\u042f\u0430-\u044f\u0401\u0451]")


def _msg(mid, direction):
    return {"msg_id": mid, "direction": direction}


class NewIncomingIdsTest(unittest.TestCase):
    def test_only_new_in_messages_in_order(self):
        msgs = [_msg("a", "IN"), _msg("b", "OUT"), _msg("c", "IN"), _msg("d", "IN")]
        self.assertEqual(app.new_incoming_ids(msgs, {"a"}), ["c", "d"])

    def test_out_messages_ignored(self):
        msgs = [_msg("x", "OUT"), _msg("y", "OUT")]
        self.assertEqual(app.new_incoming_ids(msgs, set()), [])

    def test_empty_seen_returns_all_in_ids(self):
        msgs = [_msg("a", "IN"), _msg("b", "OUT"), _msg("c", "IN")]
        self.assertEqual(app.new_incoming_ids(msgs, set()), ["a", "c"])

    def test_no_repeats_and_empty_input(self):
        msgs = [_msg("a", "IN"), _msg("a", "IN")]
        self.assertEqual(app.new_incoming_ids(msgs, []), ["a"])
        self.assertEqual(app.new_incoming_ids([], set()), [])
        self.assertEqual(app.new_incoming_ids(None, None), [])


class NotifyTextTest(unittest.TestCase):
    def test_name_wins(self):
        self.assertEqual(app.notify_text("Alice", "ABCD1234…"), "New message from Alice")

    def test_short_address_when_no_name(self):
        self.assertEqual(app.notify_text("", "ABCD1234"), "New message from ABCD1234")

    def test_neither(self):
        self.assertEqual(app.notify_text("", ""), "New message")

    def test_long_address_not_expanded(self):
        full = "0123456789abcdef" * 4
        short = full[:8] + "…"
        text = app.notify_text("", short)
        self.assertNotIn(full, text)
        self.assertEqual(text, "New message from " + short)
        # No token in the text is longer than the short form passed in.
        self.assertTrue(all(len(w) <= len(short) for w in text.split()))


class FlashAndConstantsTest(unittest.TestCase):
    def test_should_flash(self):
        self.assertIs(app.should_flash(True), False)
        self.assertIs(app.should_flash(False), True)

    def test_poll_period(self):
        self.assertEqual(app.NOTIFY_POLL_MS, 5000)

    def test_texts_have_no_cyrillic(self):
        for text in (app.MSG_NEW_MESSAGE_FROM, app.MSG_NEW_MESSAGE, app.MSG_NOTIFY_POLL_ERROR,
                     app.notify_text("Alice", "ABCD1234"), app.notify_text("", "")):
            self.assertIsNone(CYRILLIC.search(text), text)
        self.assertEqual(app.MSG_NOTIFY_POLL_ERROR, "Could not check for new messages.")


if __name__ == "__main__":
    unittest.main()
