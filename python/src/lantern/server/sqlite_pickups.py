"""Games left for a console, kept in a SQLite file (SPEC.md § 23): what `MemoryPickups` is, surviving a restart."""

from __future__ import annotations

import dataclasses
import json
import os
from collections.abc import Collection, Iterable, Sequence

from lantern.server._sqlite import SqliteFile, StoreSchemaError
from lantern.server.pickups import PickupRefusal, SentPickups, StoredConsole, StoredPickup

__all__ = ["SCHEMA", "PickupsSchemaError", "SqlitePickups"]

#: The schema this version writes (SQLite's `user_version`).
SCHEMA = 1

PickupsSchemaError = StoreSchemaError

_TABLES = """
CREATE TABLE pickups (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    user TEXT NOT NULL,
    platform TEXT NOT NULL,
    title_id TEXT NOT NULL,
    console TEXT NOT NULL,
    state TEXT NOT NULL,
    created TEXT NOT NULL,
    updated TEXT NOT NULL,
    name TEXT,
    reason TEXT,
    left_by TEXT
);
CREATE INDEX pickups_by_user ON pickups(user);
CREATE TABLE consoles (
    user TEXT NOT NULL,
    device TEXT NOT NULL,
    platform TEXT NOT NULL,
    accept TEXT NOT NULL,
    PRIMARY KEY (user, device)
);
CREATE TABLE sent (
    user TEXT NOT NULL,
    device TEXT NOT NULL,
    client_id TEXT NOT NULL,
    content TEXT NOT NULL,
    ids TEXT NOT NULL,
    refused TEXT NOT NULL,
    at TEXT NOT NULL,
    PRIMARY KEY (user, device, client_id)
)
"""

_COLUMNS = "id, user, platform, title_id, console, state, created, updated, name, reason, left_by"


class SqlitePickups:
    """The same pickups as `MemoryPickups`, in a SQLite file; safe from several threads of one process."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self._file = SqliteFile(path, what="pickups", schema=SCHEMA, tables=_TABLES, sentinel="pickups")

    def close(self) -> None:
        self._file.close()

    def __enter__(self) -> SqlitePickups:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def consoles(self, user: str) -> list[StoredConsole]:
        with self._file.lock:
            rows = self._file.db.execute(
                "SELECT device, platform, accept FROM consoles WHERE user = ? ORDER BY rowid", (user,)
            ).fetchall()
        return [StoredConsole(*row) for row in rows]

    def set_console(self, user: str, console: StoredConsole) -> None:
        with self._file.transaction() as db:
            db.execute(
                "INSERT INTO consoles (user, device, platform, accept) VALUES (?, ?, ?, ?) "
                "ON CONFLICT(user, device) DO UPDATE SET platform = excluded.platform, accept = excluded.accept",
                (user, console.device, console.platform, console.accept),
            )

    def users(self) -> set[str]:
        with self._file.lock:
            rows = self._file.db.execute(
                "SELECT user FROM pickups UNION SELECT user FROM consoles UNION SELECT user FROM sent"
            ).fetchall()
        return {str(user) for (user,) in rows}

    def pickups(self, user: str) -> list[StoredPickup]:
        with self._file.lock:
            rows = self._file.db.execute(
                f"SELECT {_COLUMNS}, seq FROM pickups WHERE user = ? ORDER BY seq",  # noqa: S608
                (user,),
            ).fetchall()
        return [StoredPickup(*row) for row in rows]

    def leave(self, pickups: Sequence[StoredPickup], sent: SentPickups | None) -> list[StoredPickup]:
        made: list[StoredPickup] = []
        with self._file.transaction() as db:
            for p in pickups:
                values = (p.id, p.user, p.platform, p.title_id, p.console, p.state, p.created, p.updated)
                seq = db.execute(
                    f"INSERT INTO pickups ({_COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",  # noqa: S608
                    (*values, p.name, p.reason, p.by),
                ).lastrowid
                made.append(dataclasses.replace(p, seq=seq or 0))
            if sent is not None:
                db.execute(
                    "INSERT OR REPLACE INTO sent (user, device, client_id, content, ids, refused, at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (
                        sent.user,
                        sent.device,
                        sent.client_id,
                        sent.content,
                        json.dumps(sent.ids),
                        json.dumps([[r.title_id, r.console, r.reason] for r in sent.refused]),
                        sent.at,
                    ),
                )
        return made

    def sent(self, user: str, device: str, client_id: str) -> SentPickups | None:
        with self._file.lock:
            row = self._file.db.execute(
                "SELECT content, ids, refused, at FROM sent WHERE user = ? AND device = ? AND client_id = ?",
                (user, device, client_id),
            ).fetchone()
        if row is None:
            return None
        refused = tuple(PickupRefusal(*r) for r in json.loads(row[2]))
        return SentPickups(user, device, client_id, row[0], tuple(json.loads(row[1])), refused, row[3])

    def update(self, pickups: Iterable[StoredPickup]) -> None:
        with self._file.transaction() as db:
            db.executemany(
                "UPDATE pickups SET state = ?, reason = ?, updated = ? WHERE id = ?",
                [(p.state, p.reason, p.updated, p.id) for p in pickups],
            )

    def remove(self, user: str, ids: Collection[str]) -> None:
        with self._file.transaction() as db:
            db.executemany("DELETE FROM pickups WHERE user = ? AND id = ?", [(user, i) for i in ids])

    def drop_console(self, user: str, device: str) -> None:
        with self._file.transaction() as db:
            db.execute("DELETE FROM consoles WHERE user = ? AND device = ?", (user, device))

    def forget_sent(self, user: str, until: str) -> None:
        with self._file.transaction() as db:
            db.execute("DELETE FROM sent WHERE user = ? AND at <= ?", (user, until))

    def forget(self, user: str) -> None:
        with self._file.transaction() as db:
            for table in ("pickups", "consoles", "sent"):
                db.execute(f"DELETE FROM {table} WHERE user = ?", (user,))  # noqa: S608
