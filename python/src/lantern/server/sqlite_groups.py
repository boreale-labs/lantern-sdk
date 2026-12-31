"""One account's devices together, kept in a SQLite file (SPEC.md § 28): what `MemoryGroups` is, surviving a
restart."""

from __future__ import annotations

import os
from collections.abc import Sequence

from lantern.server._sqlite import SqliteFile, StoreSchemaError
from lantern.server.groups import StoredGroupDocument

__all__ = ["SCHEMA", "GroupsSchemaError", "SqliteGroups"]

#: The schema this version writes (SQLite's `user_version`).
SCHEMA = 1

GroupsSchemaError = StoreSchemaError

_TABLES = """
CREATE TABLE group_documents (
    user TEXT NOT NULL,
    homebrew TEXT NOT NULL,
    device TEXT NOT NULL,
    name TEXT NOT NULL,
    seq INTEGER NOT NULL,
    sealed TEXT NOT NULL,
    change INTEGER NOT NULL,
    PRIMARY KEY (user, homebrew, device, name)
);
CREATE TABLE group_seen (
    device TEXT PRIMARY KEY,
    at TEXT NOT NULL
);
CREATE TABLE group_change (
    last INTEGER NOT NULL
);
INSERT INTO group_change (last) VALUES (0)
"""


class SqliteGroups:
    """The same as `MemoryGroups`, in a SQLite file; safe from several threads of one process."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self._file = SqliteFile(path, what="groups", schema=SCHEMA, tables=_TABLES, sentinel="group_documents")

    def close(self) -> None:
        self._file.close()

    def __enter__(self) -> SqliteGroups:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def documents(self, user: str) -> list[StoredGroupDocument]:
        with self._file.lock:
            rows = self._file.db.execute(
                "SELECT user, homebrew, device, name, seq, sealed, change FROM group_documents WHERE user = ?", (user,)
            ).fetchall()
        return [StoredGroupDocument(*row) for row in rows]

    def keep(self, documents: Sequence[StoredGroupDocument]) -> None:
        with self._file.transaction() as db:
            (last,) = db.execute("SELECT last FROM group_change").fetchone()
            for d in documents:
                last += 1
                db.execute(
                    "INSERT OR REPLACE INTO group_documents (user, homebrew, device, name, seq, sealed, change) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (d.user, d.homebrew, d.device, d.name, d.seq, d.sealed, last),
                )
            db.execute("UPDATE group_change SET last = ?", (last,))

    def change(self) -> int:
        with self._file.lock:
            (last,) = self._file.db.execute("SELECT last FROM group_change").fetchone()
        return int(last)

    def saw(self, device: str, at: str) -> None:
        with self._file.transaction() as db:
            db.execute("INSERT OR REPLACE INTO group_seen (device, at) VALUES (?, ?)", (device, at))

    def seen(self, device: str) -> str | None:
        with self._file.lock:
            row = self._file.db.execute("SELECT at FROM group_seen WHERE device = ?", (device,)).fetchone()
        return None if row is None else str(row[0])

    def users(self) -> set[str]:
        with self._file.lock:
            rows = self._file.db.execute("SELECT DISTINCT user FROM group_documents").fetchall()
        return {row[0] for row in rows}

    def erase(self, user: str, homebrew: str | None = None, device: str | None = None) -> None:
        where, args = "user = ?", [user]
        if homebrew is not None:
            where, args = where + " AND homebrew = ?", [*args, homebrew]
        if device is not None:
            where, args = where + " AND device = ?", [*args, device]
        with self._file.transaction() as db:
            db.execute(f"DELETE FROM group_documents WHERE {where}", args)  # noqa: S608 - fixed words only
            db.execute("DELETE FROM group_seen WHERE device NOT IN (SELECT device FROM group_documents)")

    def clear(self) -> None:
        with self._file.transaction() as db:
            db.execute("DELETE FROM group_documents")
            db.execute("DELETE FROM group_seen")
