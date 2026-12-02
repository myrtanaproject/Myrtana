"""The marker of the node and the check of the file of the node.

The marker is the file myrtana.id in the folder of the node next to keys.sqlite: one line, a random number of the node
(16 bytes from the CSPRNG, 32 lower-case hex digits). There are no keys, names, paths and passwords in the marker. The marker
is created by the window of choosing a node when the node is created (after the core has created keys.sqlite) or
on the first choice of a node without a marker through "Browse…".

Functions (without tkinter and without the core, tested without a screen):
    new_node_id()                          -> a new number of the node (hex, 32 characters)
    is_valid_node_id(value)                -> True/False
    marker_path(folder)                    -> <folder>\\myrtana.id
    read_marker(folder)                    -> (MARKER_OK, number) | (MARKER_MISSING, None) |
                                              (MARKER_BAD, None)
    write_marker(folder, node_id=None, overwrite=False) -> the number; atomically (a temporary file +
                                              os.replace); MarkerError on a failure
    has_sqlite_header(path)                -> True if the file starts with the SQLite header
    looks_like_store(path)                 -> True if the file is a database of the store storage.py
                                              (read only, mode=ro; storage is not changed)
    check_node_file(path, expected_id=None) -> NodeCheck(ok, code, node_id, has_marker)
    find_node(node_id, roots, rel_folder=None, ...) -> the path of keys.sqlite or None
                                              (a search by the marker on the given roots of the drives)

The structure of the database is checked by storage.py (KeyStore.create): the tables meta and prekeys
(_SCHEMA) and the rows of meta format_version, kek_salt, meta_mac. The values of the rows are not read.

The log: only codes, without paths, node numbers, passwords and the mnemonic. The comments are in Russian.
"""

import collections
import logging
import os
import pathlib
import secrets
import sqlite3
import tempfile

MARKER_FILE_NAME = "myrtana.id"
STORE_FILE_NAME = "keys.sqlite"          # as ui_node.STORE_FILE_NAME
NODE_ID_BYTES = 16
NODE_ID_HEX_LEN = NODE_ID_BYTES * 2
MARKER_MAX_BYTES = 256                   # a larger marker is damaged (we read no more)

SQLITE_HEADER = b"SQLite format 3\x00"
# The tables and the rows of meta that storage.KeyStore.create creates (see storage._SCHEMA).
STORE_TABLES = ("meta", "prekeys")
STORE_META_ROWS = ("format_version", "kek_salt", "meta_mac")

MARKER_OK = "ok"
MARKER_MISSING = "missing"
MARKER_BAD = "bad"

# The codes of the result of check_node_file.
CHECK_OK = "OK"
CHECK_NOT_FOUND = "NOT_FOUND"            # the file does not exist
CHECK_IS_DIR = "IS_DIR"                  # a folder was chosen
CHECK_NOT_NODE = "NOT_NODE"              # not a database of the Myrtana store
CHECK_BAD_MARKER = "BAD_MARKER"          # the marker is damaged
CHECK_MARKER_MISSING = "MARKER_MISSING"  # the list has the number, but there is no marker
CHECK_MARKER_MISMATCH = "MARKER_MISMATCH"  # the marker of another node

FIND_MAX_DEPTH = 3                       # the depth of the traversal of folders in the search by the marker
FIND_MAX_DIRS = 2000                     # the limit of the number of viewed folders per root

NodeCheck = collections.namedtuple("NodeCheck", "ok code node_id has_marker")

_log = logging.getLogger("myrtana.node_marker")


class MarkerError(Exception):
    """The marker is not written. The text without paths."""


# ------------------------------------------------------------------ number and marker

def new_node_id():
    """A new random number of the node: 16 bytes of CSPRNG, 32 lower-case hex digits."""
    return secrets.token_hex(NODE_ID_BYTES)


def is_valid_node_id(value):
    """The number of the node: a string of 32 lower-case hex digits."""
    if not isinstance(value, str) or len(value) != NODE_ID_HEX_LEN:
        return False
    return all(c in "0123456789abcdef" for c in value)


def marker_path(folder):
    return os.path.join(folder, MARKER_FILE_NAME)


def read_marker(folder):
    """Read the marker of the folder. (MARKER_OK, number), (MARKER_MISSING, None) — the file does not exist,
    (MARKER_BAD, None) — it cannot be read or is not a number. It raises no exceptions."""
    path = marker_path(folder)
    try:
        if not os.path.isfile(path):
            return MARKER_MISSING, None
        with open(path, "rb") as f:
            raw = f.read(MARKER_MAX_BYTES + 1)
    except OSError:
        return MARKER_BAD, None
    if len(raw) > MARKER_MAX_BYTES:
        return MARKER_BAD, None
    try:
        text = raw.decode("ascii").strip()
    except UnicodeDecodeError:
        return MARKER_BAD, None
    if not is_valid_node_id(text):
        return MARKER_BAD, None
    return MARKER_OK, text


def write_marker(folder, node_id=None, overwrite=False):
    """Write the marker into the folder atomically (a temporary file in the same folder + os.replace).
    node_id=None — a new number. If the marker already exists and overwrite=False — MarkerError.
    Returns the written number."""
    if node_id is None:
        node_id = new_node_id()
    if not is_valid_node_id(node_id):
        raise MarkerError("invalid node number")
    if not os.path.isdir(folder):
        raise MarkerError("folder does not exist")
    target = marker_path(folder)
    if os.path.exists(target) and not overwrite:
        raise MarkerError("marker already exists")
    tmp = None
    try:
        fd, tmp = tempfile.mkstemp(prefix=".myrtana-id-", suffix=".tmp", dir=folder)
        with os.fdopen(fd, "wb") as f:
            f.write((node_id + "\n").encode("ascii"))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, target)
        tmp = None
    except OSError:
        raise MarkerError("marker not written") from None
    finally:
        if tmp is not None:
            try:
                os.remove(tmp)
            except OSError:
                pass
    return node_id


# ------------------------------------------------------------------ the check of the file of the node

def has_sqlite_header(path):
    """True if the file starts with the header of SQLite 3. It raises no exceptions."""
    try:
        with open(path, "rb") as f:
            return f.read(len(SQLITE_HEADER)) == SQLITE_HEADER
    except OSError:
        return False


def looks_like_store(path):
    """True if the file is a database of the store (storage.KeyStore.create): the SQLite header, the tables
    STORE_TABLES and the rows of meta STORE_META_ROWS. The database is opened read-only
    (the URI mode=ro), nothing is written; the values of the rows of meta are not read."""
    if not os.path.isfile(path) or not has_sqlite_header(path):
        return False
    try:
        uri = pathlib.Path(os.path.abspath(path)).as_uri() + "?mode=ro"
    except ValueError:
        return False
    conn = None
    try:
        conn = sqlite3.connect(uri, uri=True)
        tables = {row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'")}
        if not all(t in tables for t in STORE_TABLES):
            return False
        marks = ",".join("?" * len(STORE_META_ROWS))
        names = {row[0] for row in conn.execute(
            "SELECT name FROM meta WHERE name IN (%s)" % marks, STORE_META_ROWS)}
        return all(n in names for n in STORE_META_ROWS)
    except sqlite3.Error:
        return False
    finally:
        if conn is not None:
            try:
                conn.close()
            except sqlite3.Error:
                pass


def check_node_file(path, expected_id=None):
    """Check that path is the file of a node of Myrtana.

    * there is no file — CHECK_NOT_FOUND; a folder — CHECK_IS_DIR;
    * the marker next to it is damaged — CHECK_BAD_MARKER;
    * expected_id is set (the number from the list of nodes): the marker must be present (otherwise
      CHECK_MARKER_MISSING) and match (otherwise CHECK_MARKER_MISMATCH);
    * the marker is present and the number is right: the SQLite header is enough (otherwise CHECK_NOT_NODE);
    * there is no marker: the structure of the database (looks_like_store), otherwise CHECK_NOT_NODE.
    Returns NodeCheck(ok, code, node_id or None, has_marker)."""
    if not isinstance(path, str) or not path.strip():
        return NodeCheck(False, CHECK_NOT_FOUND, None, False)
    path = path.strip()
    if os.path.isdir(path):
        return NodeCheck(False, CHECK_IS_DIR, None, False)
    if not os.path.isfile(path):
        return NodeCheck(False, CHECK_NOT_FOUND, None, False)
    folder = os.path.dirname(os.path.abspath(path))
    state, node_id = read_marker(folder)
    if state == MARKER_BAD:
        return NodeCheck(False, CHECK_BAD_MARKER, None, True)
    if state == MARKER_OK:
        if expected_id is not None and node_id != expected_id:
            return NodeCheck(False, CHECK_MARKER_MISMATCH, node_id, True)
        if not has_sqlite_header(path):
            return NodeCheck(False, CHECK_NOT_NODE, node_id, True)
        return NodeCheck(True, CHECK_OK, node_id, True)
    if expected_id is not None:
        return NodeCheck(False, CHECK_MARKER_MISSING, None, False)
    if not looks_like_store(path):
        return NodeCheck(False, CHECK_NOT_NODE, None, False)
    return NodeCheck(True, CHECK_OK, None, False)


# ------------------------------------------------------------------ the search by the marker

def _folder_has_node(folder, node_id):
    """The folder has keys.sqlite and a marker with this number."""
    try:
        if not os.path.isfile(os.path.join(folder, STORE_FILE_NAME)):
            return False
    except OSError:
        return False
    state, found = read_marker(folder)
    return state == MARKER_OK and found == node_id


def relative_folder(store_path):
    """The folder of the node without a drive letter (for a search on another letter): 'E:\\\\M\\\\keys.sqlite' ->
    'M'; the root of a drive -> ''. Not a string — None."""
    if not isinstance(store_path, str) or not store_path.strip():
        return None
    folder = os.path.dirname(store_path.strip())
    _drive, rest = os.path.splitdrive(folder)
    return rest.strip("\\/")


def find_node(node_id, roots, rel_folder=None, *, max_depth=FIND_MAX_DEPTH,
              max_dirs=FIND_MAX_DIRS):
    """Find the node with the number node_id on the roots of the drives roots (a list of strings of the form 'E:\\\\';
    in the tests — any folders). The order for each root: first <root>\\<rel_folder>
    (the same folder on another letter), then the traversal of the folders up to max_depth levels (no more than max_dirs
    folders per root; hidden service folders of the form '$...' and 'System Volume Information'
    are skipped). Returns the path of keys.sqlite of the first match or None. It raises no
    exceptions."""
    if not is_valid_node_id(node_id):
        return None
    for root in roots or ():
        if not isinstance(root, str) or not root:
            continue
        try:
            if not os.path.isdir(root):
                continue
        except OSError:
            continue
        if rel_folder is not None:
            cand = os.path.join(root, rel_folder) if rel_folder else root
            if _folder_has_node(cand, node_id):
                return os.path.join(cand, STORE_FILE_NAME)
        found = _walk_find(root, node_id, max_depth, max_dirs)
        if found is not None:
            return found
    return None


def _walk_find(root, node_id, max_depth, max_dirs):
    queue = collections.deque([(root, 0)])
    seen = 0
    while queue:
        folder, depth = queue.popleft()
        seen += 1
        if seen > max_dirs:
            _log.info("node search: the limit on the number of folders was reached")
            return None
        if _folder_has_node(folder, node_id):
            return os.path.join(folder, STORE_FILE_NAME)
        if depth >= max_depth:
            continue
        try:
            with os.scandir(folder) as it:
                subdirs = sorted(e.path for e in it
                                 if e.is_dir(follow_symlinks=False) and not _skip_dir(e.name))
        except OSError:
            continue
        queue.extend((d, depth + 1) for d in subdirs)
    return None


def _skip_dir(name):
    return name.startswith("$") or name.lower() == "system volume information"
