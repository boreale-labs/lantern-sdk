"""The SQLite file the server's stores share the handling of: private on creation, versioned by `user_version`,
one transaction at a time under a lock. Internal to `lantern.server`."""

from __future__ import annotations

import contextlib
import os
import sqlite3
import threading
import time
from collections.abc import Iterator
from pathlib import Path


class StoreSchemaError(Exception):
    """The file was written by a newer version (its `schema` is above this one's): it is left as it is."""


def write_ahead(db: sqlite3.Connection, seconds: float = 5.0) -> None:
    """Turns WAL on. SQLite does not wait here as `busy_timeout` says: of two processes that create the same file at
    once, the second is told at once that it is locked. So it is asked again, for as long as a write waits."""
    until = time.monotonic() + seconds
    while True:
        try:
            db.execute("PRAGMA journal_mode = WAL").fetchall()
            return
        except sqlite3.OperationalError as e:
            # The primary code of an extended one (SQLITE_BUSY_RECOVERY, SQLITE_BUSY_SNAPSHOT…)
            if e.sqlite_errorcode & 0xFF not in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
                raise
            if time.monotonic() >= until:
                raise
            time.sleep(0.02)


class SqliteFile:
    """One SQLite file of a store. `path` is the file (created readable by its owner alone) or ``":memory:"``."""

    def __init__(self, path: str | os.PathLike[str], *, what: str, schema: int, tables: str, sentinel: str) -> None:
        name = os.fspath(path)
        if name != ":memory:":
            if Path(name).is_symlink():
                raise OSError(f"{name} is a link: it is not opened (a planted link would redirect the database)")
            if not Path(name).exists():
                os.close(os.open(name, os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600))
        self.lock = threading.RLock()
        self.db = sqlite3.connect(name, check_same_thread=False, isolation_level=None)
        try:
            self.db.execute("PRAGMA busy_timeout = 5000")
            version = self._version(what, schema)
            write_ahead(self.db)
            # In WAL, NORMAL syncs at checkpoints, not at each commit: a crash may lose the last commits but
            # never corrupts the file; the default (FULL) costs an fsync per write transaction.
            self.db.execute("PRAGMA synchronous = NORMAL")
            if version == 0:
                with self.transaction():
                    # Read again: another process may have created it meanwhile
                    self._version(what, schema)
                    if self.db.execute("SELECT 1 FROM sqlite_master WHERE name = ?", (sentinel,)).fetchone() is None:
                        for statement in tables.split(";"):
                            if statement.strip():
                                self.db.execute(statement)
                    self.db.execute(f"PRAGMA user_version = {schema}")
        except BaseException:
            self.db.close()
            raise

    def _version(self, what: str, schema: int) -> int:
        """The file's schema; StoreSchemaError when it is newer than `schema`, and nothing was written."""
        version = int(self.db.execute("PRAGMA user_version").fetchone()[0])
        if version > schema:
            raise StoreSchemaError(
                f"This {what} file is of schema {version}, newer than the {schema} this version knows: "
                "it is left as it is."
            )
        return version

    def close(self) -> None:
        with self.lock:
            self.db.close()

    def empty_log(self) -> None:
        """What was erased leaves the write-ahead log too; another connection that reads puts it off, no more."""
        with self.lock:
            self.db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()

    @contextlib.contextmanager
    def snapshot(self) -> Iterator[sqlite3.Connection]:
        """A consistent read, without the write lock: what is read is one state of the file, and writers
        go on. It must not write (use `transaction`)."""
        with self.lock:
            self.db.execute("BEGIN")
            try:
                yield self.db
            finally:
                self.db.execute("ROLLBACK")

    @contextlib.contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Everything it does, or nothing: a write transaction taken at once, under the lock."""
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                yield self.db
            except BaseException:
                self.db.execute("ROLLBACK")
                raise
            else:
                self.db.execute("COMMIT")
