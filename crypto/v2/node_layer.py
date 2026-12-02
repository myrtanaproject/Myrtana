"""Node layer (package D, step B): the store and the queues behind the owning thread.

The contract (as in onion_transport.OnionListener.run_owner and storage.KeyStore):
  * KeyStore is opened, used and closed only in one working thread of the node (node-owner); opening and closing
    also go through it;
  * any command to the store is executed in this thread; a call from another thread is put
    into the queue and waits for the result, instead of being executed directly;
  * the password is passed as an argument to open(); it does not get into the logs, the error texts and repr().

Errors — NodeError with a code: WRONG_PASSWORD, NO_STORE_FILE, BAD_PASSWORD, STORAGE_ERROR,
NODE_ALREADY_OPEN, NODE_NOT_OPEN, NODE_BUSY, INTERNAL. The exceptions of storage do not go outward:
they are wrapped into STORAGE_ERROR. The exceptions of the command itself (not of storage) are passed on as they are:
they mean an error of the calling code.

Not done here (the questions in the report of step B): the start of Tor. TorNode takes master_seed from the mnemonic,
and the store is opened by the password; the source of the seed is not settled, so Tor is not connected.
"""

import concurrent.futures
import os
import threading

import storage

NODE_OWNER_PREFIX = "node-owner"


class NodeError(Exception):
    """A node layer error. code — the code without internal details."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class NodeLayer:
    """One open store of the node and its owning thread."""

    def __init__(self):
        self._lock = threading.Lock()
        self._owner = None        # ThreadPoolExecutor(max_workers=1) — the owning thread
        self._owner_ident = None  # the ident of the owning thread (for calls from inside it)
        self._store = None        # storage.KeyStore; it is touched only in the owning thread
        self._gen = None          # the opening token: the tasks check that the store is the same

    def __repr__(self) -> str:  # the secrets and the path do not get into the logs
        return "NodeLayer(open=%s)" % (self._store is not None)

    __str__ = __repr__

    # --- the owning thread ---

    def _owner_init(self) -> None:
        self._owner_ident = threading.get_ident()

    def _drop_owner(self, owner) -> None:
        """Reset the owning thread, only if it is still the current one (a foreign one is not touched)."""
        with self._lock:
            if self._owner is not owner:
                return
            self._owner = None
            self._store = None
            self._gen = None
            self._owner_ident = None
        owner.shutdown(wait=False)

    def _open_in_owner(self, owner, path, box):
        """Runs in the node's thread. The password is taken from box and is deleted from it."""
        password = box.pop()
        store = storage.KeyStore.open(path, password)
        with self._lock:
            if self._owner is owner:
                self._store = store
                self._gen = object()
                return True
        # While it was being opened, the node was closed: the store is closed here, in its thread.
        store.close()
        return False

    # --- the life cycle ---

    def open(self, path, password: str) -> None:
        """Open the store by the password. The password is not saved and not printed."""
        if not os.path.isfile(path):
            raise NodeError("NO_STORE_FILE")
        # The password is moved into the container, so that it does not stay in the local variables of the frame.
        box = [password]
        del password
        with self._lock:
            if self._owner is not None:
                box.clear()
                raise NodeError("NODE_ALREADY_OPEN")
            owner = concurrent.futures.ThreadPoolExecutor(
                max_workers=1, thread_name_prefix=NODE_OWNER_PREFIX,
                initializer=self._owner_init)
            self._owner = owner
        try:
            ok = owner.submit(self._open_in_owner, owner, path, box).result()
        except storage.WrongPasswordError:
            box.clear()
            self._drop_owner(owner)
            raise NodeError("WRONG_PASSWORD") from None
        except storage.StorageError:
            box.clear()
            self._drop_owner(owner)
            raise NodeError("STORAGE_ERROR") from None
        except ValueError:  # for example, an empty or non-string password
            box.clear()
            self._drop_owner(owner)
            raise NodeError("BAD_PASSWORD") from None
        except Exception:  # noqa: BLE001
            box.clear()
            self._drop_owner(owner)
            raise NodeError("INTERNAL") from None
        except BaseException:  # an interruption (KeyboardInterrupt and the like): do not leave an open store
            box.clear()
            try:
                self.close()  # will close what was opened, in the node's thread
            except Exception:  # noqa: BLE001
                pass
            raise
        box.clear()
        if not ok:
            raise NodeError("NODE_NOT_OPEN")

    def close(self) -> None:
        """Close the store in its thread and stop the thread. A repeated call is safe.

        It is not called from the node's own thread: otherwise it would wait for itself. Such a call — NODE_BUSY,
        the store remains open.
"""
        if self._owner_ident is not None and threading.get_ident() == self._owner_ident \
                and self._owner is not None:
            raise NodeError("NODE_BUSY")
        with self._lock:
            owner, store = self._owner, self._store
            self._owner = None
            self._store = None
            self._gen = None
        if owner is None:
            return
        try:
            if store is not None:
                owner.submit(store.close).result()
        finally:
            owner.shutdown(wait=True)
            self._owner_ident = None

    def is_open(self) -> bool:
        return self._store is not None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

    # --- commands ---

    def run(self, fn, *args, **kwargs):
        """Execute fn(store, *args, **kwargs) in the node's thread and return the result.

        A call from the node's own thread is executed at once (otherwise a deadlock).
        The exceptions of storage are turned into NodeError(STORAGE_ERROR); other errors of fn
        are passed on as they are.
"""
        with self._lock:
            owner, store, gen = self._owner, self._store, self._gen
            ident = self._owner_ident
        if owner is None or store is None:
            raise NodeError("NODE_NOT_OPEN")

        def task():
            # The task could have been put before close(): after it the token is reset.
            if self._gen is not gen:
                raise NodeError("NODE_NOT_OPEN")
            return fn(store, *args, **kwargs)

        try:
            if threading.get_ident() == ident:
                return task()
            try:
                fut = owner.submit(task)
            except RuntimeError:  # the executor is already stopped by close()
                raise NodeError("NODE_NOT_OPEN") from None
            return fut.result()
        except storage.StorageError:
            raise NodeError("STORAGE_ERROR") from None

    # --- the queues and Hard Reset ---

    def queue_counts(self, contact_id: bytes) -> dict:
        """The number of queue rows of a contact by the statuses WAITING_KEYS and EXPIRED."""
        rows = self.run(lambda s: s.send_queue_list(contact_id))
        counts = {storage.SQ_WAITING_KEYS: 0, storage.SQ_EXPIRED: 0}
        for _msg_id, status, _created in rows:
            counts[status] = counts.get(status, 0) + 1
        return counts

    def pending_hard_reset_count(self) -> int:
        """The number of Hard Reset requests awaiting confirmation (without the content)."""
        return self.run(lambda s: len(s.pending_hard_reset_rows()))
