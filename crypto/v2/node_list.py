"""The list of nodes in the Windows profile: %LOCALAPPDATA%\\Myrtana\\nodes.json.

Entry of the list (a dictionary):
    path           — the absolute path of the store file (keys.sqlite)
    volume_serial  — the serial number of the volume in the form 'XXXX-XXXX' or None (not Windows, a network path)
    node_id        — the number of the node from the marker myrtana.id (node_marker) or None
    name           — the display name (the name of the folder of the node)
    removable      — the volume was removable (GetDriveType == DRIVE_REMOVABLE) at the last write

The file: {"version": 1, "nodes": [...]}. It is written atomically (a temporary file in the same folder +
os.replace); it is read tolerantly: no file — an empty list without a message; a broken JSON or another
structure — an empty list and a clear message (LIST_DAMAGED), without a crash; wrong entries are skipped.
An entry without node_id is kept on load: the node id is written into it from the marker
on the first open (backfill_node_id). An entry is not deleted if the flash drive is absent: the status STATUS_MISSING
("not found — insert the drive").

Functions (without tkinter; the drives and the roots are replaced in the tests):
    default_list_path(environ=None)            -> the path of nodes.json
    load_nodes(path) -> (entries, a message or None); save_nodes(path, entries)
    make_entry(store_path, node_id, ...)       -> an entry
    upsert(entries, entry, replace_path=None)  -> new list (matched by path only,)
    remove_entry(entries, path)                -> new list without that path (no files deleted)
    backfill_node_id(entry, store_path=None)   -> entry with node_id from myrtana.id
    has_same_identity(entries, entry), has_identity_duplicates(entries) -> copies of a node
    find_by_path(entries, path)                -> an entry or None
    drive_root(path), drive_type(root), is_removable_path(path), volume_serial(root),
    removable_roots(...)                       -> the volumes of Windows (ctypes, kernel32)
    resolve_entry(entry, roots=None, ...)      -> Resolved(status, path)
    status_text(status), display_row(entry, status)

The log — without paths, node numbers and folder names. The texts for the user are in English.
"""

import collections
import json
import logging
import os
import sys
import tempfile

import node_marker

LIST_FILE_NAME = "nodes.json"
LIST_DIR_NAME = "Myrtana"
LIST_VERSION = 1
LIST_MAX_BYTES = 1024 * 1024            # more — we consider it damaged

DRIVE_UNKNOWN = 0
DRIVE_NO_ROOT_DIR = 1
DRIVE_REMOVABLE = 2                      # GetDriveTypeW: a removable drive (a flash drive, a card)
DRIVE_FIXED = 3
SEM_FAILCRITICALERRORS = 0x0001          # without the system window "insert the disk"

STATUS_READY = "ready"
STATUS_MOVED = "moved"                   # found by the marker under another path (a drive letter)
STATUS_MISSING = "missing"
STATUS_MISMATCH = "mismatch"
STATUS_BAD = "bad"

# The texts for the user are in English.
LIST_DAMAGED = ("The saved list of nodes is damaged and was ignored. "
                "Use \"Browse…\" to choose your node again.")
LIST_SAVE_FAILED = "Could not save the list of nodes."
STATUS_TEXTS = {
    STATUS_READY: "ready",
    STATUS_MOVED: "ready (drive letter changed)",
    STATUS_MISSING: "not found — insert the drive",
    STATUS_MISMATCH: "a different node is at this place",
    STATUS_BAD: "not a Myrtana node",
}

Resolved = collections.namedtuple("Resolved", "status path")

_log = logging.getLogger("myrtana.node_list")


class NodeListError(Exception):
    """The list is not written. The text without paths."""


# ------------------------------------------------------------------ the file of the list

def default_list_path(environ=None):
    """<LOCALAPPDATA or ~>\\Myrtana\\nodes.json (as the path of the store by default in the core)."""
    env = os.environ if environ is None else environ
    base = env.get("LOCALAPPDATA") or os.path.expanduser("~")
    return os.path.join(base, LIST_DIR_NAME, LIST_FILE_NAME)


def _clean_entry(raw):
    """A checked copy of the entry, or None."""
    if not isinstance(raw, dict):
        return None
    path = raw.get("path")
    if not isinstance(path, str) or not path.strip():
        return None
    node_id = raw.get("node_id")
    if node_id is not None and not node_marker.is_valid_node_id(node_id):
        return None
    serial = raw.get("volume_serial")
    if serial is not None and not isinstance(serial, str):
        serial = None
    name = raw.get("name")
    if not isinstance(name, str) or not name.strip():
        name = folder_name(path)
    return {"path": path.strip(), "volume_serial": serial, "node_id": node_id,
            "name": name.strip(), "removable": bool(raw.get("removable", False))}


def load_nodes(path):
    """Read the list. (entries, None) or ([], LIST_DAMAGED). No file — ([], None).
    It raises no exceptions."""
    try:
        if not os.path.isfile(path):
            return [], None
        with open(path, "rb") as f:
            raw = f.read(LIST_MAX_BYTES + 1)
    except OSError:
        _log.warning("node list not read")
        return [], LIST_DAMAGED
    if len(raw) > LIST_MAX_BYTES:
        _log.warning("node list is too large, skipped")
        return [], LIST_DAMAGED
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        _log.warning("node list is damaged (not JSON), skipped")
        return [], LIST_DAMAGED
    if not isinstance(data, dict) or not isinstance(data.get("nodes"), list):
        _log.warning("node list: invalid structure, skipped")
        return [], LIST_DAMAGED
    entries = []
    skipped = 0
    for item in data["nodes"]:
        entry = _clean_entry(item)
        if entry is None:
            skipped += 1
            continue
        entries.append(entry)
    if skipped:
        _log.warning("node list: invalid entries skipped: %d", skipped)
    return entries, None


def save_nodes(path, entries):
    """Write the list atomically: the folder is created, a temporary file in the same folder, fsync,
    os.replace. A failure — NodeListError (the temporary file is deleted)."""
    clean = [e for e in (_clean_entry(x) for x in entries) if e is not None]
    data = json.dumps({"version": LIST_VERSION, "nodes": clean}, ensure_ascii=False,
                      indent=2).encode("utf-8")
    folder = os.path.dirname(os.path.abspath(path))
    tmp = None
    try:
        os.makedirs(folder, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".nodes-", suffix=".tmp", dir=folder)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        tmp = None
    except OSError:
        _log.warning("node list not written")
        raise NodeListError("list not written") from None
    finally:
        if tmp is not None:
            try:
                os.remove(tmp)
            except OSError:
                pass


# ------------------------------------------------------------------ entries

def folder_name(store_path):
    """The name of the folder of the node for display; the root of a drive — 'E:'."""
    folder = os.path.dirname(os.path.abspath(store_path))
    name = os.path.basename(folder.rstrip("\\/"))
    if name:
        return name
    drive, _ = os.path.splitdrive(folder)
    return drive or folder


def _same_path(a, b):
    try:
        return (os.path.normcase(os.path.normpath(os.path.abspath(a)))
                == os.path.normcase(os.path.normpath(os.path.abspath(b))))
    except (TypeError, ValueError):
        return False


def make_entry(store_path, node_id=None, volume_serial=None, removable=False, name=None):
    """A new entry of the list. The path is absolute."""
    path = os.path.abspath(store_path)
    return {"path": path, "volume_serial": volume_serial, "node_id": node_id,
            "name": name if name else folder_name(path), "removable": bool(removable)}


def entry_for_path(store_path, node_id=None, *, serial_fn=None, type_fn=None):
    """An entry with the data of the volume (the serial number, whether it is removable) by the path."""
    root = drive_root(store_path)
    serial_fn = volume_serial if serial_fn is None else serial_fn
    type_fn = drive_type if type_fn is None else type_fn
    serial = serial_fn(root) if root else None
    removable = bool(root) and type_fn(root) == DRIVE_REMOVABLE
    return make_entry(store_path, node_id, serial, removable)


def find_by_path(entries, path):
    for e in entries:
        if _same_path(e.get("path"), path):
            return e
    return None


def upsert(entries, entry, replace_path=None):
    """New list. Entries are matched by PATH only: an entry with the same path
    is replaced in place, otherwise the entry is appended, even if its node_id equals the
    node_id of another entry (a copy of a node folder is a separate entry). Other entries
    with the same path are removed, so each path is listed once.
    replace_path (optional): the entry at this path is replaced too (drive letter changed:
    the same node moved to a new path)."""
    out = []
    placed = False
    for e in entries:
        same_path = _same_path(e.get("path"), entry["path"])
        if replace_path is not None and _same_path(e.get("path"), replace_path):
            same_path = True
        if same_path:
            if not placed:
                out.append(dict(entry))
                placed = True
            continue
        out.append(e)
    if not placed:
        out.append(dict(entry))
    return out


def remove_entry(entries, path):
    """New list without the entries at this path (matched as in upsert). Only the list
    changes: the node files (keys.sqlite, myrtana.id, the folder) are never touched.
    The caller saves the list (save_nodes)."""
    return [e for e in entries if not _same_path(e.get("path"), path)]


def backfill_node_id(entry, store_path=None):
    """an entry without a node id (node_id None, e.g. an old entry from before the
    marker was written) gets the node id of the marker myrtana.id next to the store file.
    store_path — where the node is now (default: entry["path"]).
    Returns a NEW entry (copy; path, name, volume data kept, only node_id set) when the folder
    has a valid marker; otherwise the SAME entry object (it already has a node id, or the
    marker is missing or damaged: the entry is kept as is). The caller saves the list
    (upsert / save_nodes). Does not raise."""
    if not isinstance(entry, dict) or entry.get("node_id") is not None:
        return entry
    path = store_path if store_path is not None else entry.get("path")
    try:
        chk = node_marker.check_node_file(path)
    except Exception:  # noqa: BLE001
        return entry
    if not chk.ok or chk.node_id is None or not node_marker.is_valid_node_id(chk.node_id):
        return entry
    out = dict(entry)
    out["node_id"] = chk.node_id
    _log.info("list entry: node number filled in from the marker")
    return out


def has_same_identity(entries, entry):
    """True if another entry (different path) has the same node_id as entry (not None):
    a copy of a node folder with the same marker myrtana.id."""
    node_id = entry.get("node_id")
    if node_id is None:
        return False
    for e in entries:
        if e.get("node_id") == node_id and not _same_path(e.get("path"), entry.get("path")):
            return True
    return False


def has_identity_duplicates(entries):
    """True if any two entries with different paths share a node_id (not None)."""
    return any(has_same_identity(entries, e) for e in entries)


# ------------------------------------------------------------------ the volumes of Windows

def _kernel32():
    if sys.platform != "win32":
        return None
    try:
        import ctypes
        return ctypes.windll.kernel32
    except Exception:  # noqa: BLE001
        return None


class _NoDiskPrompt:
    """Without the system window "insert the disk" when an empty card reader is accessed."""

    def __enter__(self):
        self._old = None
        k = _kernel32()
        if k is not None:
            import ctypes
            old = ctypes.c_uint(0)
            try:
                if k.SetThreadErrorMode(SEM_FAILCRITICALERRORS, ctypes.byref(old)):
                    self._old = old.value
            except Exception:  # noqa: BLE001
                self._old = None
        return self

    def __exit__(self, *a):
        k = _kernel32()
        if k is not None and self._old is not None:
            try:
                k.SetThreadErrorMode(self._old, None)
            except Exception:  # noqa: BLE001
                pass
        return False


def drive_root(path):
    """The root of the drive of the path: 'E:\\\\' or None (a network path, not Windows, no letter)."""
    if not isinstance(path, str) or not path:
        return None
    drive, _ = os.path.splitdrive(os.path.abspath(path))
    if len(drive) == 2 and drive[1] == ":" and drive[0].isalpha():
        return drive.upper() + "\\"
    return None


def drive_type(root):
    """GetDriveTypeW(root); not Windows or a failure — DRIVE_UNKNOWN."""
    k = _kernel32()
    if k is None or not root:
        return DRIVE_UNKNOWN
    try:
        return int(k.GetDriveTypeW(root))
    except Exception:  # noqa: BLE001
        return DRIVE_UNKNOWN


def is_removable_path(path, type_fn=None):
    """True if the path is on a removable drive (GetDriveType == DRIVE_REMOVABLE)."""
    root = drive_root(path)
    if root is None:
        return False
    type_fn = drive_type if type_fn is None else type_fn
    return type_fn(root) == DRIVE_REMOVABLE


def volume_serial(root):
    """The serial number of the volume 'XXXX-XXXX' (GetVolumeInformationW) or None."""
    k = _kernel32()
    if k is None or not root:
        return None
    import ctypes
    serial = ctypes.c_uint32(0)
    with _NoDiskPrompt():
        try:
            ok = k.GetVolumeInformationW(ctypes.c_wchar_p(root), None, 0,
                                         ctypes.byref(serial), None, None, None, 0)
        except Exception:  # noqa: BLE001
            return None
    if not ok:
        return None
    v = serial.value
    return "%04X-%04X" % (v >> 16, v & 0xFFFF)


def logical_drive_roots():
    """The roots of the drives A–Z that are in the system (GetLogicalDrives); not Windows — []."""
    k = _kernel32()
    if k is None:
        return []
    try:
        mask = int(k.GetLogicalDrives())
    except Exception:  # noqa: BLE001
        return []
    return ["%s:\\" % chr(ord("A") + i) for i in range(26) if mask & (1 << i)]


def removable_roots(candidates=None, type_fn=None):
    """The roots of removable drives. candidates — a list of roots (by default logical_drive_roots()),
    type_fn — the function of the drive type (by default drive_type). Both are replaced in the tests."""
    roots = logical_drive_roots() if candidates is None else list(candidates)
    type_fn = drive_type if type_fn is None else type_fn
    return [r for r in roots if type_fn(r) == DRIVE_REMOVABLE]


# ------------------------------------------------------------------ the status of an entry

def _order_roots(roots, serial, serial_fn):
    """The roots with the same serial number of the volume — first."""
    if not serial:
        return list(roots)
    first, rest = [], []
    for r in roots:
        try:
            same = serial_fn(r) == serial
        except Exception:  # noqa: BLE001
            same = False
        (first if same else rest).append(r)
    return first + rest


def resolve_entry(entry, roots=None, *, serial_fn=None):
    """Where the node of the entry is now. roots — the roots for the search by the marker (by default —
    removable_roots(); in the tests — a list of folders), serial_fn — the serial number of the volume of the root.

    * the file at the path exists and the marker matches (or the entry has no number and the file is the node) —
      STATUS_READY and this path;
    * otherwise, if the entry has a number — a search by the marker over the roots (first the same folder on
      another letter, volumes with the same serial number first): found — STATUS_MOVED and the new path;
    * not found: the file at the path exists, but the marker is different/missing — STATUS_MISMATCH; the file exists but is not
      a node — STATUS_BAD; there is no file — STATUS_MISSING (the entry is not deleted).
    It raises no exceptions."""
    path = entry.get("path")
    node_id = entry.get("node_id")
    with _NoDiskPrompt():
        chk = node_marker.check_node_file(path, node_id)
        if chk.ok:
            return Resolved(STATUS_READY, path)
        if node_id is not None:
            if roots is None:
                try:
                    roots = removable_roots()
                except Exception:  # noqa: BLE001
                    roots = []
            serial_fn = volume_serial if serial_fn is None else serial_fn
            ordered = _order_roots(roots, entry.get("volume_serial"), serial_fn)
            found = node_marker.find_node(node_id, ordered, node_marker.relative_folder(path))
            if found is not None and not _same_path(found, path):
                return Resolved(STATUS_MOVED, found)
    if chk.code in (node_marker.CHECK_MARKER_MISMATCH, node_marker.CHECK_MARKER_MISSING):
        return Resolved(STATUS_MISMATCH, None)
    if chk.code in (node_marker.CHECK_NOT_NODE, node_marker.CHECK_BAD_MARKER,
                    node_marker.CHECK_IS_DIR):
        return Resolved(STATUS_BAD, None)
    return Resolved(STATUS_MISSING, None)


def status_text(status):
    return STATUS_TEXTS.get(status, STATUS_TEXTS[STATUS_MISSING])


def display_row(entry, status):
    """The line of the list in the window: "<name> (E:) — <status>"."""
    root = drive_root(entry.get("path") or "")
    where = " (%s)" % root.rstrip("\\") if root else ""
    return "%s%s — %s" % (entry.get("name") or "?", where, status_text(status))
