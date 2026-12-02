""" tests: backfilling a missing node id from the marker myrtana.id.

Only temp folders and test values are used; no windows, no real core.
Run from crypto\\v2:  .\\.venv\\Scripts\\python.exe -m unittest test_node_id_backfill
"""

import json
import os
import shutil
import sqlite3
import tempfile
import unittest

import node_list as NL
import node_lock as LK
import node_marker as NM
import ui_node_select as S


def _make_store(folder, valid_structure=False):
    """Create keys.sqlite in folder. A bare SQLite file is enough when a marker exists;
    valid_structure=True builds the tables that looks_like_store requires."""
    path = os.path.join(folder, NM.STORE_FILE_NAME)
    conn = sqlite3.connect(path)
    try:
        conn.execute("CREATE TABLE meta (name TEXT PRIMARY KEY, value BLOB)")
        conn.execute("CREATE TABLE prekeys (id INTEGER PRIMARY KEY, value BLOB)")
        if valid_structure:
            for name in NM.STORE_META_ROWS:
                conn.execute("INSERT INTO meta VALUES (?, ?)", (name, b"x"))
        conn.commit()
    finally:
        conn.close()
    return path


class BackfillBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="t144_")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.locks = []
        self.addCleanup(self._release_all)

    def _release_all(self):
        for lk in self.locks:
            LK.release(lk)

    def folder(self, name, marker=True):
        d = os.path.join(self.tmp, name)
        os.makedirs(d)
        store = _make_store(d, valid_structure=not marker)
        node_id = NM.write_marker(d) if marker else None
        return d, store, node_id

    @staticmethod
    def entry(store, node_id=None):
        return NL.make_entry(store, node_id, volume_serial=1234, removable=True, name="MyNode")


class TestBackfill(BackfillBase):
    def test_backfill_copies_marker_id(self):
        _, store, mid = self.folder("a")
        e = self.entry(store)
        snapshot = dict(e)
        out = NL.backfill_node_id(e)
        self.assertIsNot(out, e)
        self.assertEqual(out["node_id"], mid)
        for k in ("path", "name", "removable", "volume_serial"):
            self.assertEqual(out[k], snapshot[k])
        self.assertEqual(e, snapshot)           # input not mutated
        self.assertIsNone(e["node_id"])

    def test_backfill_no_marker_returns_same_object(self):
        _, store, _ = self.folder("b", marker=False)
        e = self.entry(store)
        self.assertIs(NL.backfill_node_id(e), e)
        self.assertIsNone(e["node_id"])

    def test_backfill_existing_id_unchanged(self):
        _, store, _ = self.folder("c")
        e = self.entry(store, "f" * 32)
        self.assertIs(NL.backfill_node_id(e), e)
        self.assertEqual(e["node_id"], "f" * 32)

    def test_backfill_not_a_node_or_missing_file(self):
        junk = os.path.join(self.tmp, "junk.sqlite")
        with open(junk, "wb") as f:
            f.write(b"not a database")
        e1 = self.entry(junk)
        self.assertIs(NL.backfill_node_id(e1), e1)
        e2 = self.entry(os.path.join(self.tmp, "nope", "keys.sqlite"))
        self.assertIs(NL.backfill_node_id(e2), e2)
        self.assertIs(NL.backfill_node_id(e2, os.path.join(self.tmp, "x.sqlite")), e2)

    def test_open_choice_backfills_id(self):
        d, store, mid = self.folder("d")
        e = self.entry(store)
        ok, text, path, out = S.open_choice(
            e, roots=[d], serial_fn=lambda r: 1234, type_fn=lambda r: 3)
        self.assertTrue(ok, text)
        self.assertEqual(os.path.normcase(path), os.path.normcase(store))
        self.assertEqual(out["node_id"], mid)
        self.assertIsNone(e["node_id"])

    def test_open_choice_no_marker_keeps_entry(self):
        d, store, _ = self.folder("d2", marker=False)
        e = self.entry(store)
        ok, text, path, out = S.open_choice(
            e, roots=[d], serial_fn=lambda r: 1234, type_fn=lambda r: 3)
        self.assertTrue(ok, text)
        self.assertIs(out, e)
        self.assertIsNone(out["node_id"])

    def test_two_windows_second_refused_by_node_lock(self):
        d, store, mid = self.folder("e")
        e1 = NL.backfill_node_id(self.entry(store))
        e2 = NL.backfill_node_id(self.entry(store))
        self.assertEqual(e1["node_id"], mid)
        self.assertEqual(e2["node_id"], mid)
        first = LK.acquire(e1["node_id"])
        self.assertIsNotNone(first)
        self.locks.append(first)
        self.assertIsNone(LK.acquire(e2["node_id"]))
        LK.release(first)
        again = LK.acquire(e2["node_id"])        # free again after release
        self.assertIsNotNone(again)
        self.locks.append(again)

    def test_old_list_entry_without_node_id_is_kept(self):
        _, store, mid = self.folder("f")
        lst = os.path.join(self.tmp, "nodes.json")
        old = {"version": 1, "nodes": [
            {"path": store, "volume_serial": 1234, "name": "Old", "removable": False}]}
        with open(lst, "w", encoding="utf-8") as f:
            json.dump(old, f)
        entries, err = NL.load_nodes(lst)
        self.assertIsNone(err)
        self.assertEqual(len(entries), 1)
        self.assertIsNone(entries[0]["node_id"])
        self.assertEqual(entries[0]["name"], "Old")
        self.assertEqual(NL.backfill_node_id(entries[0])["node_id"], mid)

    def test_no_marker_folder_lock_unchanged(self):
        d, _, _ = self.folder("g", marker=False)
        first = LK.acquire_folder(d)
        self.assertIsNotNone(first)
        self.locks.append(first)
        self.assertIsNone(LK.acquire_folder(d))
        LK.release(first)
        again = LK.acquire_folder(d)
        self.assertIsNotNone(again)
        self.locks.append(again)


if __name__ == "__main__":
    unittest.main()
