r""" tests: conversation view pure logic of crypto\v2\ui_chat.py (no Tk, no display).

Run from tools:  ..\crypto\v2\.venv\Scripts\python.exe -B -m unittest test_chat_view_logic
"""

import logging
import os
import re
import sys
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(_HERE), "crypto", "v2"))

import ui_chat as C  # noqa: E402

CYRILLIC = re.compile("[\u0410-\u044f\u0401\u0451]")
IK = "ab" * 32
BODY = "SECRET-BODY-text-7f3a"


def mid(n):
    return "%032x" % n


def msg(n, direction, status, ts):
    return {"msg_id": mid(n), "direction": direction, "status": status, "ts_ms": ts}


class FakeCoreError(Exception):
    def __init__(self, code, text=""):
        super().__init__(text)
        self.code = code


class FakeClient:
    """call(name, **kw) -> dict, like core_client.CoreClient."""

    def __init__(self, bodies=None, fail=None):
        self.calls = []
        self.bodies = bodies if bodies is not None else {}
        self.fail = fail

    def call(self, name, **kw):
        self.calls.append((name, dict(kw)))
        if self.fail is not None:
            raise self.fail
        return {"text": self.bodies.get(kw["msg_id"], BODY)}


class ListHandler(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.records = []

    def emit(self, record):
        self.records.append(record.getMessage())


class T148(unittest.TestCase):
    def sample(self):
        return [
            msg(3, C.DIR_OUT, C.STATUS_DELIVERED, 3000),
            msg(1, C.DIR_IN, C.STATUS_RECEIVED, 1000),
            msg(2, C.DIR_OUT, C.STATUS_SENT, 2000),
            msg(4, C.DIR_IN, C.STATUS_RECEIVED, 4000),
        ]

    def test_bubble_side(self):
        self.assertEqual(C.bubble_side(C.DIR_OUT), "right")
        self.assertEqual(C.bubble_side(C.DIR_IN), "left")
        self.assertEqual(C.bubble_side("whatever"), "left")
        self.assertEqual(C.bubble_side(None), "left")
        self.assertEqual((C.SIDE_OWN, C.SIDE_PEER), ("right", "left"))

    def test_chronological(self):
        msgs = [msg(5, C.DIR_IN, C.STATUS_RECEIVED, 2000),
                msg(9, C.DIR_IN, C.STATUS_RECEIVED, 1000),
                msg(2, C.DIR_OUT, C.STATUS_SENT, 2000)]
        out = C.chronological(msgs)
        self.assertEqual([m["msg_id"] for m in out], [mid(9), mid(2), mid(5)])

    def test_layout_sides_and_order(self):
        items = C.layout_bubbles(self.sample())
        self.assertEqual([i["msg_id"] for i in items], [mid(1), mid(2), mid(3), mid(4)])
        self.assertEqual([i["side"] for i in items], ["left", "right", "right", "left"])
        self.assertEqual([i["own"] for i in items], [False, True, True, False])

    def test_status_shown_for_every_own_message(self):
        items = {i["msg_id"]: i for i in C.layout_bubbles(self.sample())}
        self.assertTrue(items[mid(2)]["show_status"])
        self.assertEqual(items[mid(2)]["status"], C.status_text(C.STATUS_SENT))
        self.assertEqual(items[mid(2)]["status"], "Sent")
        self.assertTrue(items[mid(3)]["show_status"])
        self.assertEqual(items[mid(3)]["status"], "Delivered")
        for k in (mid(1), mid(4)):
            self.assertFalse(items[k]["show_status"])
            self.assertEqual(items[k]["status"], "")

    def test_meta_text(self):
        items = {i["msg_id"]: i for i in C.layout_bubbles(self.sample())}
        own = items[mid(3)]
        self.assertEqual(C.meta_text(own), own["time"] + C.META_SEP + "Delivered")
        peer = items[mid(1)]
        self.assertEqual(C.meta_text(peer), peer["time"])
        self.assertNotIn(C.META_SEP, C.meta_text(peer))

    def test_missing_text(self):
        msgs = self.sample()
        items = C.layout_bubbles(msgs, {mid(1): "hello"})
        by = {i["msg_id"]: i for i in items}
        self.assertEqual(by[mid(1)]["text"], "hello")
        self.assertTrue(by[mid(1)]["has_text"])
        for k in (mid(2), mid(3), mid(4)):
            self.assertEqual(by[k]["text"], C.TEXT_UNAVAILABLE)
            self.assertFalse(by[k]["has_text"])
        self.assertTrue(all(not i["has_text"] for i in C.layout_bubbles(msgs)))

    def test_fetch_message_texts(self):
        msgs = self.sample()
        texts = {mid(1): "cached"}
        client = FakeClient(bodies={mid(2): "two", mid(3): "three", mid(4): "four"})
        self.assertIsNone(C.fetch_message_texts(client, IK, msgs, texts))
        self.assertEqual(len(client.calls), 3)
        self.assertTrue(all(c[0] == "message_get" for c in client.calls))
        self.assertEqual(sorted(c[1]["msg_id"] for c in client.calls),
                         [mid(2), mid(3), mid(4)])
        self.assertEqual(texts, {mid(1): "cached", mid(2): "two", mid(3): "three",
                                 mid(4): "four"})
        # Everything cached now: no further calls.
        self.assertIsNone(C.fetch_message_texts(client, IK, msgs, texts))
        self.assertEqual(len(client.calls), 3)

    def test_fetch_failure_text_has_no_secrets(self):
        msgs = self.sample()
        texts = {}
        exc = FakeCoreError("STORAGE_ERROR", "boom " + BODY + " card=XYZ-CARD key=KEY-MATERIAL")
        client = FakeClient(fail=exc)
        err = C.fetch_message_texts(client, IK, msgs, texts)
        self.assertIsInstance(err, str)
        self.assertTrue(err)
        for secret in (BODY, "XYZ-CARD", "KEY-MATERIAL", IK):
            self.assertNotIn(secret, err)
        self.assertEqual(err, C.error_text("STORAGE_ERROR"))
        self.assertEqual(texts, {})

    def test_secrecy_in_logs(self):
        root = logging.getLogger()
        handler = ListHandler()
        old_level = root.level
        root.addHandler(handler)
        root.setLevel(logging.DEBUG)
        try:
            msgs = self.sample()
            texts = {}
            self.assertIsNone(C.fetch_message_texts(FakeClient(), IK, msgs, texts))
            items = C.layout_bubbles(msgs, texts)
            for it in items:
                C.meta_text(it)
            err = C.fetch_message_texts(
                FakeClient(fail=FakeCoreError("INTERNAL", BODY)), IK, msgs, {})
        finally:
            root.removeHandler(handler)
            root.setLevel(old_level)
        self.assertEqual(texts[mid(1)], BODY)
        self.assertFalse([r for r in handler.records if BODY in r])
        self.assertNotIn(BODY, err)

    def test_scroll_fraction(self):
        f = C.scroll_fraction
        self.assertEqual(f(100, 0, 1000), 0.1)
        self.assertGreater(f(300, 0, 1000), f(100, 0, 1000))
        self.assertGreater(f(100, 50, 1000), f(100, 0, 1000))
        self.assertAlmostEqual(f(100, 50, 1000), 0.15)
        self.assertEqual(f(5000, 0, 1000), 1.0)
        self.assertEqual(f(-500, 0, 1000), 0.0)
        for args in ((0, 0, 100), (50, 10, 100), (1e6, 5, 10), (-3, -4, 10)):
            self.assertTrue(0.0 <= f(*args) <= 1.0)
        # total_px <= 0 gives 0.0 (no division by zero).
        self.assertEqual(f(10, 5, 0), 0.0)
        self.assertEqual(f(10, 5, -1), 0.0)
        self.assertEqual(f(10, 5, None), 0.0)

    def test_english_only_texts(self):
        self.assertIsNone(CYRILLIC.search(C.TEXT_UNAVAILABLE))
        self.assertIsNone(CYRILLIC.search(C.META_SEP))


class T148PollHelpers(unittest.TestCase):
    def test_next_new_ids_order_and_filter(self):
        msgs = [{"msg_id": mid(3)}, {"msg_id": mid(1)}, {"msg_id": mid(2)}]
        self.assertEqual(C.next_new_ids(msgs, {mid(1)}), [mid(3), mid(2)])
        self.assertEqual(C.next_new_ids(msgs, []), [mid(3), mid(1), mid(2)])

    def test_next_new_ids_all_cached_empty(self):
        msgs = [msg(1, "in", "NEW", 1), msg(2, "out", "SENT", 2)]
        self.assertEqual(C.next_new_ids(msgs, {mid(1): "a", mid(2): "b"}), [])
        self.assertEqual(C.next_new_ids([], None), [])

    def test_next_new_ids_full_message_dicts(self):
        msgs = [msg(5, "in", "NEW", 5), msg(6, "out", "SENT", 6)]
        self.assertEqual(C.next_new_ids(msgs, {mid(5)}), [mid(6)])

    def test_should_auto_scroll_true(self):
        self.assertTrue(C.should_auto_scroll(1.0))
        self.assertTrue(C.should_auto_scroll(1.0 - C.AUTO_SCROLL_EPS / 2))

    def test_should_auto_scroll_false(self):
        self.assertFalse(C.should_auto_scroll(0.5))
        for bad in (None, True, False, "1.0"):
            self.assertFalse(C.should_auto_scroll(bad), repr(bad))

    def test_poll_error_once(self):
        f = C.poll_error_once
        self.assertEqual(f(None, "BUSY"), ("BUSY", "BUSY"))
        self.assertEqual(f("BUSY", "BUSY"), (None, "BUSY"))
        self.assertEqual(f("BUSY", "TIMEOUT"), ("TIMEOUT", "TIMEOUT"))
        self.assertEqual(f("BUSY", None), (None, None))
        self.assertEqual(f(None, None), (None, None))

    def test_poll_constants(self):
        self.assertEqual(C.CHAT_POLL_MS, 5000)
        self.assertIsInstance(C.CHAT_POLL_MS, int)
        self.assertEqual(C.AUTO_SCROLL_EPS, 0.001)
        self.assertIsInstance(C.AUTO_SCROLL_EPS, float)

    def test_poll_texts_english_only(self):
        # poll_error_once adds no text of its own: it returns the given code as is
        for code in ("BUSY", "TIMEOUT"):
            shown, _ = C.poll_error_once(None, code)
            self.assertIsNone(CYRILLIC.search(shown))


class T148Corrections(unittest.TestCase):
    def test_sender_caption_name_and_fallback(self):
        self.assertEqual(C.sender_caption("Alice", "AAAA…"), "Alice")
        self.assertEqual(C.sender_caption("  Bob  ", "x"), "Bob")
        self.assertEqual(C.sender_caption("", "ABCD1234"), "ABCD1234")
        self.assertEqual(C.sender_caption("   ", "ABCD1234"), "ABCD1234")

    def test_sender_caption_returns_given_short_address(self):
        short = "X" * 64
        self.assertEqual(C.sender_caption("", short), short)
        self.assertLessEqual(len(C.sender_caption("", short)), len(short))

    def test_smaller_font_size(self):
        self.assertEqual(C.smaller_font_size(10), 9)
        self.assertEqual(C.smaller_font_size(-13), -12)  # pixels: one smaller in magnitude
        self.assertEqual(C.smaller_font_size(6), 6)
        self.assertEqual(C.smaller_font_size(5), C.CAPTION_FONT_MIN_PT)
        self.assertEqual(C.smaller_font_size(7), 6)
        self.assertEqual(C.smaller_font_size(-5), -C.CAPTION_FONT_MIN_PT)

    def test_caption_font_constants(self):
        self.assertEqual(C.CAPTION_FONT_MIN_PT, 6)
        self.assertTrue(C.CAPTION_FONT_BASE)

    def test_caption_english_only(self):
        self.assertEqual(C.NO_VALUE, "—")
        for name, short in (("", ""), ("   ", None), ("", "ABCD1234")):
            self.assertIsNone(CYRILLIC.search(C.sender_caption(name, short)))
        self.assertEqual(C.sender_caption("", ""), C.NO_VALUE)


class T152StripTrailingBlank(unittest.TestCase):
    def test_strips_trailing(self):
        self.assertEqual(C.strip_trailing_blank("hello\n\n  "), "hello")

    def test_keeps_inner_newlines(self):
        self.assertEqual(C.strip_trailing_blank("a\n\nb\n"), "a\n\nb")

    def test_keeps_leading_spaces(self):
        self.assertEqual(C.strip_trailing_blank("  x\n"), "  x")

    def test_empty_and_only_newlines(self):
        self.assertEqual(C.strip_trailing_blank(""), "")
        self.assertEqual(C.strip_trailing_blank("\n\n\n"), "")

    def test_non_string_unchanged(self):
        self.assertIsNone(C.strip_trailing_blank(None))
        obj = object()
        self.assertIs(C.strip_trailing_blank(obj), obj)


class T148MessageParts(unittest.TestCase):
    INCOMING = [C.PART_BUBBLE, C.PART_NICKNAME, C.PART_META]
    OWN = [C.PART_BUBBLE, C.PART_META]

    def test_incoming_parts(self):
        item = {"own": False, "side": "left", "text": "hi", "time": "t",
                "status": "", "show_status": False}
        self.assertEqual(C.message_parts(item), ["bubble", "nickname", "meta"])

    def test_own_parts(self):
        item = {"own": True, "side": "right", "text": "hi", "time": "t",
                "status": "Sent", "show_status": True}
        parts = C.message_parts(item)
        self.assertEqual(parts, ["bubble", "meta"])
        self.assertNotIn("nickname", parts)

    def test_incoming_order(self):
        parts = C.message_parts({"own": False})
        self.assertLess(parts.index(C.PART_BUBBLE), parts.index(C.PART_NICKNAME))
        self.assertLess(parts.index(C.PART_NICKNAME), parts.index(C.PART_META))

    def test_non_dict_is_incoming(self):
        for bad in (None, "x", 5, [], object()):
            self.assertEqual(C.message_parts(bad), self.INCOMING)

    def test_part_constants(self):
        self.assertEqual(C.PART_BUBBLE, "bubble")
        self.assertEqual(C.PART_NICKNAME, "nickname")
        self.assertEqual(C.PART_META, "meta")

    def test_parts_from_layout_bubbles(self):
        items = C.layout_bubbles([
            msg(1, C.DIR_OUT, C.STATUS_SENT, 1000),
            msg(2, C.DIR_IN, C.STATUS_RECEIVED, 2000),
        ])
        by_id = {i["msg_id"]: i for i in items}
        self.assertEqual(C.message_parts(by_id[mid(1)]), self.OWN)
        self.assertEqual(C.message_parts(by_id[mid(2)]), self.INCOMING)


if __name__ == "__main__":
    unittest.main()
