"""Tests of without a display and without a live core: node_marker, node_list, ui_node_select
(pure functions and SelectorState), ui_node (the button "Choose folder…"), CoreSession from
tools\\run_node_ui.py with the core factory replaced. A real KeyStore — only in temporary
folders (as in test_node_store_move); core_entry is not started; nodes.json is not created in the user
profile (the path of the list is in a temporary folder). Test values only.

Run from crypto\\v2:  .venv\\Scripts\\python.exe -B -m unittest test_node_select_screen -v
"""

import logging
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
import unittest.mock

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.normpath(os.path.join(HERE, "..", "..", "tools"))
if TOOLS not in sys.path:
    sys.path.insert(0, TOOLS)

import node_list as NL
import node_marker as NM
import storage
import ui_node
import ui_node_select as S
import run_node_ui as R

TEST_PW = "test-password-123"
TEST_WORDS = ["alpha%d" % i for i in range(12)]      # a test "mnemonic" (not a real one)
ID_A = "0123456789abcdef0123456789abcdef"
ID_B = "fedcba9876543210fedcba9876543210"
CYRILLIC = re.compile("[\u0400-\u04ff]")


def rb(path):
    with open(path, "rb") as f:
        return f.read()


class TmpCase(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.tmp = os.path.realpath(self._td.name)
        self.addCleanup(self._td.cleanup)

    def mkdir(self, *parts):
        p = os.path.join(self.tmp, *parts)
        os.makedirs(p, exist_ok=True)
        return p

    def fake_store(self, folder, marker=None, name="keys.sqlite"):
        """A database with the structure of the store (meta/prekeys and the rows of meta) without passwords."""
        path = os.path.join(folder, name)
        conn = sqlite3.connect(path)
        conn.execute("CREATE TABLE meta (name TEXT PRIMARY KEY, value BLOB)")
        conn.execute("CREATE TABLE prekeys (id INTEGER PRIMARY KEY)")
        for n in NM.STORE_META_ROWS:
            conn.execute("INSERT INTO meta VALUES (?, ?)", (n, b"x"))
        conn.commit()
        conn.close()
        if marker:
            NM.write_marker(folder, marker)
        return path


class LogCapture:
    """Capture of all logging records (root, DEBUG)."""

    def __enter__(self):
        self.records = []
        outer = self

        class H(logging.Handler):
            def emit(self, record):
                outer.records.append(record)

        self._h = H(logging.DEBUG)
        self._root = logging.getLogger()
        self._old = self._root.level
        self._root.addHandler(self._h)
        self._root.setLevel(logging.DEBUG)
        return self

    def __exit__(self, *a):
        self._root.removeHandler(self._h)
        self._root.setLevel(self._old)
        return False

    def text(self):
        out = []
        for r in self.records:
            out.append(r.getMessage())
            out.append(str(r.args))
        return "\n".join(out)


# ------------------------------------------------------------------ 1. the marker

class MarkerTests(TmpCase):
    def test_new_id_format(self):
        a, b = NM.new_node_id(), NM.new_node_id()
        self.assertTrue(NM.is_valid_node_id(a))
        self.assertEqual(len(a), 32)
        self.assertNotEqual(a, b)

    def test_is_valid_node_id_rejects_bad(self):
        for bad in (None, 5, "", "abc", ID_A.upper(), ID_A[:-1], ID_A + "0", "g" * 32):
            self.assertFalse(NM.is_valid_node_id(bad), repr(bad))

    def test_write_read_roundtrip(self):
        folder = self.mkdir("n")
        node_id = NM.write_marker(folder)
        self.assertEqual(NM.read_marker(folder), (NM.MARKER_OK, node_id))
        self.assertEqual(NM.read_marker(folder)[1], node_id)

    def test_marker_content_is_32_hex_and_newline_only(self):
        folder = self.mkdir("n")
        node_id = NM.write_marker(folder)
        with open(NM.marker_path(folder), "rb") as f:
            raw = f.read()
        self.assertRegex(raw.decode("ascii"), r"^[0-9a-f]{32}\n$")
        self.assertEqual(len(raw), 33)
        self.assertEqual(raw, node_id.encode("ascii") + b"\n")
        low = raw.lower()
        self.assertNotIn(b"keys", low)
        self.assertNotIn(os.path.basename(folder).encode(), raw)

    def test_marker_name(self):
        self.assertEqual(NM.MARKER_FILE_NAME, "myrtana.id")
        self.assertEqual(NM.marker_path("X"), os.path.join("X", "myrtana.id"))

    def test_missing_and_bad_marker(self):
        folder = self.mkdir("n")
        self.assertEqual(NM.read_marker(folder), (NM.MARKER_MISSING, None))
        for content in (b"not-an-id\n", b"", b"\xff\xfe", ID_A.upper().encode(),
                        b"0" * 300):
            with open(NM.marker_path(folder), "wb") as f:
                f.write(content)
            self.assertEqual(NM.read_marker(folder), (NM.MARKER_BAD, None), content[:10])

    def test_write_given_id_and_refusals(self):
        folder = self.mkdir("n")
        self.assertEqual(NM.write_marker(folder, ID_A), ID_A)
        with self.assertRaises(NM.MarkerError):
            NM.write_marker(folder, ID_B)                 # already there, without overwrite
        self.assertEqual(NM.read_marker(folder), (NM.MARKER_OK, ID_A))
        self.assertEqual(NM.write_marker(folder, ID_B, overwrite=True), ID_B)
        self.assertEqual(NM.read_marker(folder), (NM.MARKER_OK, ID_B))
        with self.assertRaises(NM.MarkerError):
            NM.write_marker(folder, "bad", overwrite=True)
        with self.assertRaises(NM.MarkerError):
            NM.write_marker(os.path.join(self.tmp, "no-such"), ID_A)

    def test_atomic_write_no_temp_left_and_old_kept_on_failure(self):
        folder = self.mkdir("n")
        NM.write_marker(folder, ID_A)
        with unittest.mock.patch("os.replace", side_effect=OSError("boom")):
            with self.assertRaises(NM.MarkerError):
                NM.write_marker(folder, ID_B, overwrite=True)
        self.assertEqual(NM.read_marker(folder), (NM.MARKER_OK, ID_A))
        self.assertEqual(os.listdir(folder), [NM.MARKER_FILE_NAME])
        NM.write_marker(folder, ID_B, overwrite=True)
        self.assertEqual(os.listdir(folder), [NM.MARKER_FILE_NAME])

    def test_wrong_id_refused_by_check(self):
        folder = self.mkdir("n")
        path = self.fake_store(folder, ID_A)
        ok = NM.check_node_file(path, ID_A)
        self.assertTrue(ok.ok)
        self.assertEqual(ok.node_id, ID_A)
        bad = NM.check_node_file(path, ID_B)
        self.assertFalse(bad.ok)
        self.assertEqual(bad.code, NM.CHECK_MARKER_MISMATCH)

    def test_wrong_id_not_found_by_find(self):
        folder = self.mkdir("root", "n")
        self.fake_store(folder, ID_A)
        self.assertIsNone(NM.find_node(ID_B, [os.path.join(self.tmp, "root")]))
        self.assertIsNone(NM.find_node("not-an-id", [os.path.join(self.tmp, "root")]))


# ------------------------------------------------------------------ 2. the list

def entry_for(path, node_id=ID_A, **kw):
    return NL.make_entry(path, node_id, volume_serial=kw.get("serial", "ABCD-1234"),
                         removable=kw.get("removable", False))


class ListTests(TmpCase):
    def test_save_load_roundtrip(self):
        lp = os.path.join(self.tmp, "sub", "nodes.json")
        e = entry_for(os.path.join(self.tmp, "N", "keys.sqlite"), removable=True)
        NL.save_nodes(lp, [e])
        entries, warn = NL.load_nodes(lp)
        self.assertIsNone(warn)
        self.assertEqual(entries, [e])

    def test_no_file_is_empty_without_message(self):
        self.assertEqual(NL.load_nodes(os.path.join(self.tmp, "none.json")), ([], None))

    def test_damaged_json_is_empty_and_message_no_exception(self):
        lp = os.path.join(self.tmp, "nodes.json")
        for content in (b"{not json", b"\xff\xfe\x00", b"[]", b'{"nodes": 5}', b""):
            with open(lp, "wb") as f:
                f.write(content)
            entries, warn = NL.load_nodes(lp)
            self.assertEqual(entries, [], content)
            self.assertEqual(warn, NL.LIST_DAMAGED, content)

    def test_oversize_list_damaged(self):
        lp = os.path.join(self.tmp, "nodes.json")
        with open(lp, "wb") as f:
            f.write(b" " * (NL.LIST_MAX_BYTES + 10))
        self.assertEqual(NL.load_nodes(lp), ([], NL.LIST_DAMAGED))

    def test_bad_entries_skipped(self):
        lp = os.path.join(self.tmp, "nodes.json")
        good = entry_for(os.path.join(self.tmp, "N", "keys.sqlite"))
        NL.save_nodes(lp, [good])
        import json
        with open(lp, encoding="utf-8") as fh:
            data = json.load(fh)
        data["nodes"] += [5, {"path": ""}, {"path": "x", "node_id": "bad"}]
        with open(lp, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        entries, warn = NL.load_nodes(lp)
        self.assertIsNone(warn)
        self.assertEqual(entries, [good])

    def test_atomic_save_leaves_only_the_list(self):
        folder = self.mkdir("L")
        lp = os.path.join(folder, "nodes.json")
        NL.save_nodes(lp, [entry_for(os.path.join(self.tmp, "A", "keys.sqlite"))])
        NL.save_nodes(lp, [entry_for(os.path.join(self.tmp, "B", "keys.sqlite"), ID_B)])
        self.assertEqual(os.listdir(folder), ["nodes.json"])
        self.assertEqual(len(NL.load_nodes(lp)[0]), 1)

    def test_failed_save_keeps_old_list_and_removes_temp(self):
        folder = self.mkdir("L")
        lp = os.path.join(folder, "nodes.json")
        old = entry_for(os.path.join(self.tmp, "A", "keys.sqlite"))
        NL.save_nodes(lp, [old])
        before = rb(lp)
        with unittest.mock.patch("os.replace", side_effect=OSError("boom")):
            with self.assertRaises(NL.NodeListError):
                NL.save_nodes(lp, [old, entry_for(os.path.join(self.tmp, "B", "keys.sqlite"),
                                                  ID_B)])
        self.assertEqual(rb(lp), before)
        self.assertEqual(os.listdir(folder), ["nodes.json"])

    def test_upsert_matches_by_path_only(self):
        p1 = os.path.join(self.tmp, "A", "keys.sqlite")
        p2 = os.path.join(self.tmp, "B", "keys.sqlite")
        entries = [entry_for(p1, ID_A)]
        copy = NL.upsert(entries, entry_for(p2, ID_A))         # the same number, another path
        self.assertEqual(len(copy), 2)
        self.assertEqual([e["path"] for e in copy],
                         [os.path.abspath(p1), os.path.abspath(p2)])
        other = NL.upsert(entries, entry_for(p1, ID_B))        # the same path — replacement
        self.assertEqual([e["node_id"] for e in other], [ID_B])
        same = NL.upsert(entries, entry_for(p1, ID_A))         # the same path and number
        self.assertEqual(len(same), 1)
        both = NL.upsert(entries, entry_for(p2, ID_B))
        self.assertEqual(len(both), 2)

    def test_upsert_copy_with_same_node_id_stays_separate(self):
        p1 = os.path.join(self.tmp, "A", "keys.sqlite")
        p2 = os.path.join(self.tmp, "B", "keys.sqlite")
        e1, e2 = entry_for(p1, ID_A), entry_for(p2, ID_A)
        out = NL.upsert(NL.upsert([], e1), e2)
        self.assertEqual(out, [e1, e2])
        out = NL.upsert(out, entry_for(p2, ID_A, serial="1111-2222"))   # update of the copy
        self.assertEqual(len(out), 2)
        self.assertEqual(out[0], e1)
        self.assertEqual(out[1]["volume_serial"], "1111-2222")

    def test_upsert_replace_path_replaces_old_entry(self):
        old = os.path.join(self.tmp, "E", "N", "keys.sqlite")
        new = os.path.join(self.tmp, "F", "N", "keys.sqlite")
        keep = os.path.join(self.tmp, "K", "keys.sqlite")
        entries = [entry_for(keep, ID_B), entry_for(old, ID_A)]
        out = NL.upsert(entries, entry_for(new, ID_A), replace_path=old)
        self.assertEqual([e["path"] for e in out],
                         [os.path.abspath(keep), os.path.abspath(new)])
        # without replace_path the old record would remain separately
        self.assertEqual(len(NL.upsert(entries, entry_for(new, ID_A))), 3)
        # replace_path with a non-existent path — simply an addition
        out = NL.upsert(entries, entry_for(new, ID_A),
                        replace_path=os.path.join(self.tmp, "Z", "keys.sqlite"))
        self.assertEqual(len(out), 3)

    def test_has_same_identity(self):
        p1 = os.path.join(self.tmp, "A", "keys.sqlite")
        p2 = os.path.join(self.tmp, "B", "keys.sqlite")
        p3 = os.path.join(self.tmp, "C", "keys.sqlite")
        entries = [entry_for(p1, ID_A)]
        self.assertTrue(NL.has_same_identity(entries, entry_for(p2, ID_A)))     # copy
        self.assertFalse(NL.has_same_identity(entries, entry_for(p2, ID_B)))    # unique
        self.assertFalse(NL.has_same_identity(entries, entry_for(p1, ID_A)))    # itself
        self.assertFalse(NL.has_same_identity(entries, entry_for(p2, None)))    # without a number
        self.assertFalse(NL.has_same_identity(
            [entry_for(p1, None)], entry_for(p3, None)))
        self.assertFalse(NL.has_same_identity([], entry_for(p2, ID_A)))

    def test_has_identity_duplicates(self):
        p1 = os.path.join(self.tmp, "A", "keys.sqlite")
        p2 = os.path.join(self.tmp, "B", "keys.sqlite")
        p3 = os.path.join(self.tmp, "C", "keys.sqlite")
        self.assertFalse(NL.has_identity_duplicates([]))
        self.assertFalse(NL.has_identity_duplicates([entry_for(p1, ID_A)]))
        self.assertFalse(NL.has_identity_duplicates(
            [entry_for(p1, ID_A), entry_for(p2, ID_B)]))
        self.assertFalse(NL.has_identity_duplicates(
            [entry_for(p1, None), entry_for(p2, None)]))
        self.assertTrue(NL.has_identity_duplicates(
            [entry_for(p1, ID_A), entry_for(p2, ID_B), entry_for(p3, ID_A)]))

    def test_default_list_path_uses_environ_not_profile(self):
        p = NL.default_list_path({"LOCALAPPDATA": self.tmp})
        self.assertEqual(p, os.path.join(self.tmp, "Myrtana", "nodes.json"))
        self.assertFalse(os.path.exists(p))

    def test_remember_saves_and_reports_failure(self):
        lp = os.path.join(self.tmp, "nodes.json")
        e = entry_for(os.path.join(self.tmp, "A", "keys.sqlite"))
        entries, warn = S.remember(lp, [], e)
        self.assertIsNone(warn)
        self.assertEqual(NL.load_nodes(lp)[0], [e])
        with unittest.mock.patch("os.replace", side_effect=OSError("boom")):
            new, warn = S.remember(lp, entries, entry_for(
                os.path.join(self.tmp, "B", "keys.sqlite"), ID_B))
        self.assertEqual(warn, NL.LIST_SAVE_FAILED)
        self.assertEqual(len(new), 2)                      # the record is in memory
        self.assertEqual(len(NL.load_nodes(lp)[0]), 1)     # the file is not changed


# ------------------------------------------------------------------ 3-4. statuses and search

class StatusTests(TmpCase):
    def test_removed_drive_is_missing_entry_kept(self):
        lp = os.path.join(self.tmp, "nodes.json")
        e = entry_for(os.path.join(self.tmp, "gone", "N", "keys.sqlite"), removable=True)
        NL.save_nodes(lp, [e])
        empty_root = self.mkdir("emptyroot")
        res = NL.resolve_entry(e, roots=[empty_root], serial_fn=lambda r: "ABCD-1234")
        self.assertEqual(res.status, NL.STATUS_MISSING)
        self.assertIsNone(res.path)
        self.assertEqual(NL.status_text(res.status), "not found \u2014 insert the drive")
        self.assertEqual(NL.STATUS_TEXTS[NL.STATUS_MISSING], "not found \u2014 insert the drive")
        self.assertIn("not found \u2014 insert the drive", NL.display_row(e, res.status))
        ok, err, path, same = S.open_choice(e, [empty_root], serial_fn=lambda r: None)
        self.assertFalse(ok)
        self.assertEqual(err, S.ERR_NODE_NOT_FOUND)
        self.assertIn("insert the drive", err)
        self.assertIsNone(path)
        self.assertIs(same, e)
        self.assertEqual(NL.load_nodes(lp)[0], [e])        # the record is not deleted

    def test_no_roots_is_missing(self):
        e = entry_for(os.path.join(self.tmp, "gone", "keys.sqlite"))
        self.assertEqual(NL.resolve_entry(e, roots=[]).status, NL.STATUS_MISSING)

    def test_ready(self):
        folder = self.mkdir("N")
        path = self.fake_store(folder, ID_A)
        e = entry_for(path)
        res = NL.resolve_entry(e, roots=[])
        self.assertEqual((res.status, res.path), (NL.STATUS_READY, path))
        ok, err, p, same = S.open_choice(e, [])
        self.assertEqual((ok, err, p), (True, "", path))
        self.assertIs(same, e)

    def test_moved_drive_letter(self):
        old_root = os.path.join(self.tmp, "oldroot")       # "the old letter" — there is no volume
        new_root = self.mkdir("newroot")
        folder = self.mkdir("newroot", "M")
        new_path = self.fake_store(folder, ID_A)
        e = entry_for(os.path.join(old_root, "M", "keys.sqlite"), removable=True)
        e["name"] = "MyNode"
        res = NL.resolve_entry(e, roots=[new_root], serial_fn=lambda r: "ABCD-1234")
        self.assertEqual(res.status, NL.STATUS_MOVED)
        self.assertEqual(os.path.normcase(res.path), os.path.normcase(new_path))
        self.assertEqual(NL.status_text(NL.STATUS_MOVED), "ready (drive letter changed)")
        ok, err, path, moved = S.open_choice(e, [new_root], serial_fn=lambda r: "ABCD-1234",
                                             type_fn=lambda r: NL.DRIVE_REMOVABLE)
        self.assertTrue(ok)
        self.assertEqual(os.path.normcase(path), os.path.normcase(new_path))
        self.assertIsNot(moved, e)
        self.assertEqual(os.path.normcase(moved["path"]), os.path.normcase(new_path))
        self.assertEqual(moved["node_id"], ID_A)
        self.assertEqual(moved["name"], "MyNode")          # the name is kept
        self.assertTrue(moved["removable"])

    def test_mismatch_other_marker_at_place(self):
        folder = self.mkdir("N")
        path = self.fake_store(folder, ID_B)
        e = entry_for(path, ID_A)
        self.assertEqual(NL.resolve_entry(e, roots=[]).status, NL.STATUS_MISMATCH)
        ok, err, p, _ = S.open_choice(e, [])
        self.assertEqual((ok, err, p), (False, S.ERR_MARKER_MISMATCH, None))

    def test_bad_not_a_node(self):
        folder = self.mkdir("N")
        NM.write_marker(folder, ID_A)
        path = os.path.join(folder, "keys.sqlite")
        with open(path, "wb") as f:
            f.write(b"plain text, not sqlite")
        e = entry_for(path, ID_A)
        self.assertEqual(NL.resolve_entry(e, roots=[]).status, NL.STATUS_BAD)
        ok, err, _, _ = S.open_choice(e, [])
        self.assertEqual((ok, err), (False, S.ERR_NOT_NODE))

    def test_find_node_rel_folder_then_walk_and_skips(self):
        root = self.mkdir("R")
        self.fake_store(self.mkdir("R", "M"), ID_A)
        hit = NM.find_node(ID_A, [root], "M")
        self.assertEqual(os.path.normcase(hit),
                         os.path.normcase(os.path.join(root, "M", "keys.sqlite")))
        deep = self.mkdir("R2", "a", "b", "c", "d")
        self.fake_store(deep, ID_A)
        self.assertIsNone(NM.find_node(ID_A, [os.path.join(self.tmp, "R2")]))   # deeper than 3
        self.assertIsNotNone(NM.find_node(ID_A, [os.path.join(self.tmp, "R2")], max_depth=4))
        self.fake_store(self.mkdir("R3", "$RECYCLE.BIN"), ID_A)
        self.assertIsNone(NM.find_node(ID_A, [os.path.join(self.tmp, "R3")]))
        self.assertIsNone(NM.find_node(ID_A, [os.path.join(self.tmp, "nope"), "", None]))

    def test_removable_roots_with_type_fn(self):
        types = {"E:\\": NL.DRIVE_REMOVABLE, "C:\\": NL.DRIVE_FIXED, "F:\\": NL.DRIVE_REMOVABLE}
        got = NL.removable_roots(list(types), type_fn=types.get)
        self.assertEqual(got, ["E:\\", "F:\\"])

    def test_serial_ordering_prefers_same_volume(self):
        r1, r2 = self.mkdir("r1"), self.mkdir("r2")
        self.fake_store(self.mkdir("r1", "X"), ID_A)       # the same number on two roots
        self.fake_store(self.mkdir("r2", "X"), ID_A)
        e = entry_for(os.path.join(self.tmp, "old", "X", "keys.sqlite"), serial="2222-2222")
        res = NL.resolve_entry(e, roots=[r1, r2],
                               serial_fn=lambda r: "2222-2222" if r == r2 else "1111-1111")
        self.assertEqual(res.status, NL.STATUS_MOVED)
        self.assertTrue(res.path.startswith(r2))

    def test_entry_for_path_uses_serial_and_type_fns(self):
        e = NL.entry_for_path(os.path.join(self.tmp, "N", "keys.sqlite"), ID_A,
                              serial_fn=lambda r: "AAAA-BBBB",
                              type_fn=lambda r: NL.DRIVE_REMOVABLE)
        self.assertEqual(e["volume_serial"], "AAAA-BBBB")
        self.assertTrue(e["removable"])
        self.assertEqual(e["node_id"], ID_A)


# ------------------------------------------------------------------ 5. Browse / Create (a real KeyStore)

class RealStoreCase(TmpCase):
    template = None

    @classmethod
    def setUpClass(cls):
        cls._ttd = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        cls.template = os.path.join(cls._ttd.name, "keys.sqlite")
        st = storage.KeyStore.create(cls.template, TEST_PW)
        st.close()

    @classmethod
    def tearDownClass(cls):
        cls._ttd.cleanup()

    def real_store(self, *parts):
        folder = self.mkdir(*parts)
        path = os.path.join(folder, "keys.sqlite")
        shutil.copyfile(self.template, path)
        return path


class BrowseTests(RealStoreCase):
    def test_text_file_rejected_not_remembered(self):
        folder = self.mkdir("T")
        path = os.path.join(folder, "keys.sqlite")
        with open(path, "wb") as f:
            f.write(b"hello, not a database")
        ok, err, entry = S.browse_choice(path)
        self.assertFalse(ok)
        self.assertIsNone(entry)
        self.assertEqual(err, S.ERR_NOT_NODE)
        self.assertIn("not a Myrtana node", err)
        self.assertFalse(os.path.exists(NM.marker_path(folder)))   # the marker was not created

    def test_foreign_sqlite_rejected(self):
        folder = self.mkdir("F")
        path = os.path.join(folder, "other.sqlite")
        conn = sqlite3.connect(path)
        conn.execute("CREATE TABLE t (x)")
        conn.commit()
        conn.close()
        ok, err, entry = S.browse_choice(path)
        self.assertEqual((ok, err, entry), (False, S.ERR_NOT_NODE, None))
        self.assertFalse(os.path.exists(NM.marker_path(folder)))

    def test_folder_and_missing_rejected(self):
        folder = self.mkdir("D")
        self.assertEqual(S.browse_choice(folder)[:2], (False, S.ERR_IS_DIR))
        self.assertEqual(S.browse_choice(os.path.join(folder, "no.sqlite"))[:2],
                         (False, S.ERR_FILE_NOT_FOUND))
        self.assertEqual(S.browse_choice("")[:2], (False, S.ERR_FILE_NOT_FOUND))
        self.assertEqual(S.browse_choice(None)[:2], (False, S.ERR_FILE_NOT_FOUND))

    def test_bad_marker_rejected(self):
        path = self.real_store("B")
        with open(NM.marker_path(os.path.dirname(path)), "wb") as f:
            f.write(b"garbage")
        ok, err, entry = S.browse_choice(path)
        self.assertEqual((ok, err, entry), (False, S.ERR_BAD_MARKER, None))

    def test_real_node_without_marker_accepted_marker_created(self):
        path = self.real_store("N")
        folder = os.path.dirname(path)
        self.assertEqual(NM.read_marker(folder)[0], NM.MARKER_MISSING)
        ok, err, entry = S.browse_choice(path, serial_fn=lambda r: "AAAA-BBBB",
                                         type_fn=lambda r: NL.DRIVE_REMOVABLE)
        self.assertTrue(ok)
        self.assertEqual(err, "")
        state, node_id = NM.read_marker(folder)
        self.assertEqual(state, NM.MARKER_OK)
        self.assertEqual(entry["node_id"], node_id)
        self.assertEqual(os.path.normcase(entry["path"]), os.path.normcase(path))
        self.assertEqual(entry["volume_serial"], "AAAA-BBBB")
        self.assertTrue(entry["removable"])
        self.assertEqual(entry["name"], "N")
        # the database and the file were not changed by the browsing, except for the new marker
        self.assertEqual(sorted(os.listdir(folder)), ["keys.sqlite", "myrtana.id"])
        st = storage.KeyStore.open(path, TEST_PW)         # the node still opens
        st.close()

    def test_real_node_with_marker_accepted(self):
        path = self.real_store("M")
        folder = os.path.dirname(path)
        NM.write_marker(folder, ID_A)
        ok, err, entry = S.browse_choice(path)
        self.assertTrue(ok)
        self.assertEqual(entry["node_id"], ID_A)
        self.assertEqual(NM.read_marker(folder), (NM.MARKER_OK, ID_A))   # the number did not change

    def test_marker_write_failure_does_not_block(self):
        path = self.real_store("RO")
        with unittest.mock.patch.object(NM, "write_marker",
                                        side_effect=NM.MarkerError("x")):
            ok, err, entry = S.browse_choice(path)
        self.assertTrue(ok)
        self.assertIsNone(entry["node_id"])

    def test_looks_like_store_is_read_only(self):
        path = self.real_store("RD")
        before = rb(path)
        self.assertTrue(NM.looks_like_store(path))
        self.assertEqual(rb(path), before)
        self.assertEqual(os.listdir(os.path.dirname(path)), ["keys.sqlite"])

    def test_create_choice(self):
        folder = self.mkdir("C")
        ok, err, path = S.create_choice(folder)
        self.assertEqual((ok, err), (True, ""))
        self.assertEqual(path, os.path.join(folder, "keys.sqlite"))
        self.assertEqual(S.create_choice(os.path.join(folder, "none"))[:2],
                         (False, S.ERR_FOLDER_NOT_FOUND))
        self.assertEqual(S.create_choice("")[:2], (False, S.ERR_FOLDER_NOT_FOUND))
        real = self.real_store("Has")
        ok, err, path = S.create_choice(os.path.dirname(real))
        self.assertEqual((ok, err, path), (False, ui_node.ERR_FOLDER_HAS_NODE, None))
        self.assertEqual(rb(real), rb(self.template))

    def test_write_node_marker_after_create(self):
        folder = self.mkdir("W")
        node_id = ui_node.write_node_marker(os.path.join(folder, "keys.sqlite"))
        self.assertEqual(NM.read_marker(folder), (NM.MARKER_OK, node_id))
        again = ui_node.write_node_marker(os.path.join(folder, "keys.sqlite"))
        self.assertNotEqual(again, node_id)                # the old marker was replaced
        self.assertEqual(NM.read_marker(folder), (NM.MARKER_OK, again))
        self.assertIsNone(ui_node.write_node_marker(os.path.join(self.tmp, "no", "k")))


# ------------------------------------------------------------------ 6-7. one node at a time, closing

class SelectorStateTests(unittest.TestCase):
    def test_close_first_text(self):
        self.assertEqual(S.MSG_CLOSE_FIRST, "Close the node first.")
        self.assertTrue((S.MSG_NODE_OPEN % "N").endswith("Close the node first."))

    def test_same_node_id_open_is_refused_until_closed(self):
        self.assertIn("same identity", S.WARN_SAME_IDENTITY)
        st = S.SelectorState()
        self.assertEqual(st.can_open(ID_A), (True, ""))
        st.mark_open("E:\\M\\keys.sqlite", S.RESULT_OPENED, open_node_id=ID_A)
        self.assertEqual(st.can_open(ID_A), (False, S.ERR_SAME_NODE_OPEN))
        self.assertEqual(st.begin(ID_A), (False, S.ERR_SAME_NODE_OPEN))
        self.assertFalse(st.busy)
        self.assertEqual(st.can_open(ID_B), (False, S.MSG_CLOSE_FIRST))   # another — a common refusal
        self.assertEqual(st.can_open(None), (False, S.MSG_CLOSE_FIRST))
        st.mark_closed()
        self.assertIsNone(st.open_node_id)
        self.assertEqual(st.can_open(ID_A), (True, ""))
        self.assertEqual(st.begin(ID_A), (True, ""))

    def test_idle_can_choose(self):
        st = S.SelectorState()
        self.assertEqual(st.can_choose(), (True, ""))
        self.assertFalse(st.is_open)

    def test_open_node_refuses_every_choice(self):
        st = S.SelectorState()
        self.assertEqual(st.begin(), (True, ""))
        st.mark_open(os.path.join("C:\\", "N", "keys.sqlite"), S.RESULT_OPENED)
        self.assertTrue(st.is_open)
        self.assertFalse(st.busy)
        # open from the list / Browse / create — all go through can_choose (and begin)
        for _ in ("open_choice", "browse_choice", "create_choice"):
            self.assertEqual(st.can_choose(), (False, "Close the node first."))
            self.assertEqual(st.begin(), (False, "Close the node first."))
        self.assertFalse(st.busy)
        st.mark_closed()
        self.assertEqual(st.can_choose(), (True, ""))

    def test_busy_password_window_refuses(self):
        st = S.SelectorState()
        self.assertEqual(st.begin(), (True, ""))
        self.assertEqual(st.can_choose(), (False, S.MSG_FINISH_WINDOW))
        st.end()
        self.assertEqual(st.can_choose(), (True, ""))

    def test_outcome_recorded(self):
        st = S.SelectorState()
        st.mark_open("C:\\N\\keys.sqlite", S.RESULT_CREATED)
        self.assertEqual(st.outcome, S.RESULT_CREATED)
        self.assertEqual(S.RESULT_CREATED, R.RESULT_CREATED)
        self.assertEqual(S.RESULT_OPENED, R.RESULT_OPENED)

    def test_close_not_open_quits(self):
        self.assertEqual(S.SelectorState().close_request(), S.ACTION_QUIT)

    def test_close_removable_asks_confirmation(self):
        st = S.SelectorState()
        st.mark_open("E:\\M\\keys.sqlite", S.RESULT_OPENED)
        calls = []

        def type_fn(root):
            calls.append(root)
            return NL.DRIVE_REMOVABLE

        self.assertEqual(st.close_request(type_fn=type_fn), S.ACTION_WARN_REMOVABLE)
        self.assertEqual(calls, ["E:\\"])
        self.assertIn("Close the node before removing the drive", S.WARN_REMOVE_DRIVE)
        self.assertIn("Close the node before removing the drive", S.WARN_REMOVE_DRIVE_ASK)
        self.assertTrue(S.WARN_REMOVE_DRIVE_ASK.rstrip().endswith("?"))

    def test_close_fixed_drive_no_question(self):
        st = S.SelectorState()
        st.mark_open("C:\\M\\keys.sqlite", S.RESULT_OPENED)
        self.assertEqual(st.close_request(type_fn=lambda r: NL.DRIVE_FIXED),
                         S.ACTION_CLOSE_AND_QUIT)

    def test_close_network_path_no_question(self):
        st = S.SelectorState()
        st.mark_open("\\\\server\\share\\keys.sqlite", S.RESULT_OPENED)
        self.assertEqual(st.close_request(type_fn=lambda r: NL.DRIVE_REMOVABLE),
                         S.ACTION_CLOSE_AND_QUIT)


# ------------------------------------------------------------------ CoreSession

class FakeCore:
    def __init__(self, alive=True):
        self._alive = alive
        self.stops = []

    def alive(self):
        return self._alive

    def stop(self, client=None):
        self.stops.append(client)
        self._alive = False


class FakeClient:
    def __init__(self):
        self.entered = 0
        self.exited = 0

    def __enter__(self):
        self.entered += 1
        return self

    def __exit__(self, *a):
        self.exited += 1
        return False


class CoreSessionTests(TmpCase):
    def make(self, spawn_error=None):
        self.cores, self.clients, self.spawn_args = [], [], []

        def spawn(pipe, path):
            self.spawn_args.append((pipe, path))
            if spawn_error:
                raise spawn_error
            c = FakeCore()
            self.cores.append(c)
            return c

        def client_factory(pipe):
            c = FakeClient()
            self.clients.append(c)
            return c

        return R.CoreSession("pipe1", client_factory, spawn)

    def test_connect_spawns_with_absolute_path(self):
        s = self.make()
        p = os.path.join(self.tmp, "N", "keys.sqlite")
        client = s.connect(p)
        self.assertIs(client, self.clients[0])
        self.assertEqual(self.spawn_args, [("pipe1", os.path.abspath(p))])
        self.assertTrue(s.active())
        self.assertEqual(s.path, os.path.abspath(p))

    def test_same_path_reuses_core(self):
        s = self.make()
        p = os.path.join(self.tmp, "N", "keys.sqlite")
        c1 = s.connect(p)
        c2 = s.connect(p.upper())
        self.assertIs(c1, c2)
        self.assertEqual(len(self.cores), 1)

    def test_other_path_stops_previous_core(self):
        s = self.make()
        s.connect(os.path.join(self.tmp, "A", "keys.sqlite"))
        s.connect(os.path.join(self.tmp, "B", "keys.sqlite"))
        self.assertEqual(len(self.cores), 2)
        self.assertEqual(len(self.cores[0].stops), 1)      # one node at a time
        self.assertEqual(self.clients[0].exited, 1)
        self.assertEqual(self.cores[1].stops, [])

    def test_dead_core_is_respawned(self):
        s = self.make()
        p = os.path.join(self.tmp, "A", "keys.sqlite")
        s.connect(p)
        self.cores[0]._alive = False
        s.connect(p)
        self.assertEqual(len(self.cores), 2)

    def test_stop_stops_core_and_client_and_is_idempotent(self):
        s = self.make()
        s.connect(os.path.join(self.tmp, "A", "keys.sqlite"))
        s.stop()
        self.assertFalse(s.active())
        self.assertIsNone(s.path)
        self.assertEqual(self.cores[0].stops, [self.clients[0]])
        self.assertEqual(self.clients[0].exited, 1)
        s.stop()
        self.assertEqual(len(self.cores[0].stops), 1)

    def test_spawn_failure_is_core_start_error_without_text(self):
        secret_path = os.path.join(self.tmp, "SecretFolder", "keys.sqlite")
        s = self.make(spawn_error=OSError("cannot start " + secret_path + " " + TEST_PW))
        with self.assertRaises(R.CoreStartError) as cm:
            s.connect(secret_path)
        self.assertNotIn("SecretFolder", str(cm.exception))
        self.assertNotIn(TEST_PW, str(cm.exception))
        self.assertFalse(s.active())

    def test_dead_core_on_connect_is_error_and_core_stopped(self):
        created = []

        def spawn(pipe, path):
            c = FakeCore(alive=False)
            created.append(c)
            return c

        s = R.CoreSession("p", lambda pipe: FakeClient(), spawn)
        with self.assertRaises(R.CoreStartError):
            s.connect(os.path.join(self.tmp, "A", "keys.sqlite"))
        self.assertEqual(len(created[0].stops), 1)
        self.assertFalse(s.active())

    def test_client_never_connects_core_times_out(self):
        class Bad:
            def __enter__(self):
                raise OSError("no pipe")

            def __exit__(self, *a):
                return False

        core = FakeCore()
        t = [0.0]
        with self.assertRaises(R.CoreStartError):
            R.connect_spawned(core, "p", lambda pipe: Bad(), timeout=1.0,
                              sleep=lambda s: t.__setitem__(0, t[0] + 0.6),
                              clock=lambda: t[0])


# ------------------------------------------------------------------ 8. password, mnemonic, paths in the log and the errors

class SecretsTests(RealStoreCase):
    def test_logs_and_errors_have_no_secrets_or_user_paths(self):
        marker_folder = self.mkdir("UserSecretFolder", "Node")
        store = os.path.join(marker_folder, "keys.sqlite")
        shutil.copyfile(self.template, store)
        lp = os.path.join(self.tmp, "UserSecretFolder", "nodes.json")
        texts = []
        with LogCapture() as cap:
            ok, err, entry = S.browse_choice(store)
            texts.append(err)
            ok2, err2, e2 = S.browse_choice(os.path.join(marker_folder, "missing.sqlite"))
            texts.append(err2)
            with open(os.path.join(marker_folder, "junk.sqlite"), "wb") as f:
                f.write(b"junk")
            texts.append(S.browse_choice(os.path.join(marker_folder, "junk.sqlite"))[1])
            entries, warn = S.remember(lp, [], entry)
            texts.append(warn or "")
            with open(lp, "wb") as f:
                f.write(b"{broken")
            texts.append(NL.load_nodes(lp)[1])
            with unittest.mock.patch("os.replace", side_effect=OSError(store)):
                texts.append(S.remember(lp, [], entry)[1])
            gone = dict(entry, path=os.path.join(self.tmp, "UserSecretFolder", "gone", "k"))
            texts.append(S.open_choice(gone, [])[1])
            texts.append(S.create_choice(os.path.join(self.tmp, "UserSecretFolder"))[1])
            # core errors: the password and the words of the "mnemonic" in the exception text
            class Boom:
                code = "WRONG_PASSWORD"

                def call(self, name, **kw):
                    raise RuntimeError("fail " + TEST_PW + " " + " ".join(TEST_WORDS))

            new_dir = self.mkdir("UserSecretFolder", "New")
            ok3, t3 = ui_node.do_create(Boom(), os.path.join(new_dir, "keys.sqlite"),
                                        TEST_PW, TEST_PW)
            texts.append(t3)
            ok4, t4 = ui_node.do_open(Boom(), store, TEST_PW)
            texts.append(t4)

            class Garbage:
                def call(self, name, **kw):
                    return {"mnemonic": " ".join(TEST_WORDS[:5]), "extra": TEST_PW}

            ok5, t5 = ui_node.do_create(Garbage(), os.path.join(new_dir, "keys.sqlite"),
                                        TEST_PW, TEST_PW)
            texts.append(t5)
            # a failure of the core start through CoreSession
            def spawn(pipe, path):
                raise OSError(path + TEST_PW)
            try:
                R.CoreSession("p", lambda p: FakeClient(), spawn).connect(store)
            except R.CoreStartError as e:
                texts.append(str(e))
        log = cap.text()
        self.assertTrue(cap.records)                       # the log is really captured
        everything = log + "\n" + "\n".join(texts)
        self.assertNotIn(TEST_PW, everything)
        for w in TEST_WORDS:
            self.assertNotIn(w, everything)
        for r in cap.records:
            self.assertFalse(r.exc_info, "exception with a traceback in the log")
        # the full paths of the user and their parts are not in the log and not in the texts
        self.assertNotIn(self.tmp, everything)
        self.assertNotIn("UserSecretFolder", everything)
        self.assertNotIn(ID_A, log)

    def test_node_id_not_in_log(self):
        path = self.real_store("IdLog")
        with LogCapture() as cap:
            ok, err, entry = S.browse_choice(path)
            S.open_choice(entry, [])
        self.assertNotIn(entry["node_id"], cap.text())


# ------------------------------------------------------------------ 9. texts in English

class EnglishTextsTests(unittest.TestCase):
    def constants(self, module):
        return {n: v for n, v in vars(module).items()
                if n.isupper() and isinstance(v, str)}

    def test_select_texts_english(self):
        for name, value in self.constants(S).items():
            self.assertIsNone(CYRILLIC.search(value), name)

    def test_node_list_texts_english(self):
        for name in ("LIST_DAMAGED", "LIST_SAVE_FAILED"):
            self.assertIsNone(CYRILLIC.search(getattr(NL, name)), name)
        for k, v in NL.STATUS_TEXTS.items():
            self.assertIsNone(CYRILLIC.search(v), k)

    def test_all_check_codes_have_english_text(self):
        codes = [NM.CHECK_NOT_FOUND, NM.CHECK_IS_DIR, NM.CHECK_NOT_NODE, NM.CHECK_BAD_MARKER,
                 NM.CHECK_MARKER_MISSING, NM.CHECK_MARKER_MISMATCH, "UNKNOWN"]
        for c in codes:
            t = S.check_text(c)
            self.assertTrue(t)
            self.assertIsNone(CYRILLIC.search(t), c)
        self.assertEqual(S.check_text("UNKNOWN"), S.ERR_NOT_NODE)

    def test_ui_node_143_texts_english(self):
        for n in ("FOLDER_BUTTON", "ERR_FOLDER_HAS_NODE", "ERR_CORE_START", "MARKER_NOT_WRITTEN"):
            self.assertIsNone(CYRILLIC.search(getattr(ui_node, n)), n)
        self.assertEqual(ui_node.FOLDER_BUTTON, "Choose folder\u2026")

    def test_required_phrases(self):
        self.assertEqual(S.MSG_CLOSE_FIRST, "Close the node first.")
        self.assertIn("Close the node before removing the drive", S.WARN_REMOVE_DRIVE)
        self.assertEqual(NL.STATUS_TEXTS[NL.STATUS_MISSING], "not found \u2014 insert the drive")
        self.assertIn("damaged", NL.LIST_DAMAGED)


# ------------------------------------------------------------------ 10. ui_node: Choose folder…

class FakeTkTests(TmpCase):
    """The screens are built on a replaced tkinter (MagicMock): there is no display."""

    def build(self, cls, **kw):
        tk = unittest.mock.MagicMock()
        with unittest.mock.patch.dict(sys.modules, {"tkinter": tk}):
            screen = cls(None, None, expected_path=os.path.join(self.tmp, "keys.sqlite"), **kw)
            screen.show()
        texts = [c.kwargs.get("text") for c in tk.Button.call_args_list]
        return screen, texts

    def test_create_with_choose_folder_has_button(self):
        screen, texts = self.build(ui_node.CreateNodeScreen, connect=lambda p: None,
                                   choose_folder=lambda: "")
        self.assertIn("Choose folder\u2026", texts)

    def test_create_without_param_is_as_in_142(self):
        screen, texts = self.build(ui_node.CreateNodeScreen)
        self.assertNotIn(ui_node.FOLDER_BUTTON, texts)
        self.assertIn(ui_node.CREATE_BUTTON, texts)
        screen2, texts2 = self.build(ui_node.CreateNodeScreen, connect=lambda p: None)
        self.assertNotIn(ui_node.FOLDER_BUTTON, texts2)      # without choose_folder — there is no button

    def test_choose_folder_without_connect_ignored(self):
        screen, texts = self.build(ui_node.CreateNodeScreen, choose_folder=lambda: "")
        self.assertNotIn(ui_node.FOLDER_BUTTON, texts)

    def test_open_screen_has_no_choose_folder(self):
        screen, texts = self.build(ui_node.OpenNodeScreen)
        self.assertNotIn(ui_node.FOLDER_BUTTON, texts)
        self.assertNotIn("choose_folder", ui_node.OpenNodeScreen.__init__.__code__.co_varnames)

    def test_set_folder_accepts_free_folder(self):
        folder = self.mkdir("Free")
        screen = ui_node.CreateNodeScreen(None, None, connect=lambda p: None,
                                          choose_folder=lambda: "")
        ok, err = screen.set_folder(folder)
        self.assertEqual((ok, err), (True, ""))
        self.assertEqual(screen.store_path, os.path.join(folder, "keys.sqlite"))

    def test_set_folder_rejects_existing_keys_sqlite(self):
        folder = self.mkdir("Busy")
        existing = os.path.join(folder, "keys.sqlite")
        with open(existing, "wb") as f:
            f.write(b"existing")
        other = self.mkdir("Other")
        screen = ui_node.CreateNodeScreen(None, None, expected_path=os.path.join(other, "k"),
                                          connect=lambda p: None, choose_folder=lambda: "")
        before = screen.store_path
        ok, err = screen.set_folder(folder)
        self.assertEqual((ok, err), (False, ui_node.ERR_FOLDER_HAS_NODE))
        self.assertEqual(screen.store_path, before)           # the path is not accepted
        self.assertEqual(rb(existing), b"existing")

    def test_set_folder_rejects_missing_and_empty(self):
        screen = ui_node.CreateNodeScreen(None, None, connect=lambda p: None,
                                          choose_folder=lambda: "")
        self.assertEqual(screen.set_folder(os.path.join(self.tmp, "nope"))[0], False)
        self.assertEqual(screen.set_folder("  ")[1], ui_node.ERR_PATH_EMPTY)

    def test_existing_store_refused_by_validation(self):
        existing = os.path.join(self.tmp, "keys.sqlite")
        with open(existing, "wb") as f:
            f.write(b"x")
        ok, err = ui_node.validate_store_path(existing, ui_node.MODE_CREATE)
        self.assertEqual((ok, err), (False, ui_node.ERR_PATH_EXISTS))


# ------------------------------------------------------------------ 11. import without tkinter

class NoTkinterImportTests(unittest.TestCase):
    def test_modules_import_without_tkinter(self):
        code = ("import sys\n"
                "sys.modules['tkinter'] = None\n"
                "sys.path[:0] = [%r, %r]\n"
                "import node_marker, node_list, ui_node_select, ui_node, run_node_ui\n"
                "assert sys.modules['tkinter'] is None\n"
                "print('imported')\n" % (HERE, TOOLS))
        res = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True,
                             text=True, timeout=60, cwd=HERE)
        self.assertEqual(res.returncode, 0, res.stderr[-500:])
        self.assertIn("imported", res.stdout)

    def test_screen_needs_tkinter_only_inside_methods(self):
        code = ("import sys\n"
                "sys.modules['tkinter'] = None\n"
                "sys.path[:0] = [%r, %r]\n"
                "import ui_node_select as S\n"
                "scr = S.NodeSelectScreen(None, 'x', lambda p: None, lambda: None)\n"
                "try:\n"
                "    scr.run()\n"
                "except ImportError:\n"
                "    print('needs tk in run')\n" % (HERE, TOOLS))
        res = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True,
                             text=True, timeout=60, cwd=HERE)
        self.assertEqual(res.returncode, 0, res.stderr[-500:])
        self.assertIn("needs tk in run", res.stdout)


if __name__ == "__main__":
    unittest.main()
