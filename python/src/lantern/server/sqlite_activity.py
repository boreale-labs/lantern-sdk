"""The accounts' activity kept in a SQLite file (SPEC.md § 5.8): what `MemoryActivity` is, surviving a restart."""

from __future__ import annotations

import os

from lantern.server._sqlite import SqliteFile, StoreSchemaError
from lantern.server.activity import ACTIVITY_LIMIT, StoredActivity

__all__ = ["SCHEMA", "ActivitySchemaError", "SqliteActivity"]

#: The schema this version writes (SQLite's `user_version`).
SCHEMA = 1

ActivitySchemaError = StoreSchemaError

_TABLES = """
CREATE TABLE activity (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL,
    user TEXT NOT NULL,
    kind TEXT NOT NULL,
    time TEXT NOT NULL,
    device TEXT NOT NULL,
    device_id TEXT NOT NULL,
    platform TEXT,
    title_id TEXT,
    homebrew TEXT,
    name TEXT
);
CREATE INDEX activity_by_user ON activity(user, seq);
CREATE INDEX activity_by_time ON activity(time)
"""

_COLUMNS = "id, user, kind, time, device, device_id, platform, title_id, homebrew, name"


def _item(row: tuple[object, ...]) -> StoredActivity:
    def text(i: int) -> str | None:
        value = row[i]
        return value if isinstance(value, str) else None

    return StoredActivity(
        id=str(row[0]),
        user=str(row[1]),
        kind=str(row[2]),
        time=str(row[3]),
        device=str(row[4]),
        device_id=str(row[5]),
        platform=text(6),
        title_id=text(7),
        homebrew=text(8),
        name=text(9),
        seq=int(str(row[10])),
    )


class SqliteActivity:
    """The same activity as `MemoryActivity`, in a SQLite file; safe from several threads and processes."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self._file = SqliteFile(path, what="activity", schema=SCHEMA, tables=_TABLES, sentinel="activity")

    def close(self) -> None:
        self._file.close()

    def __enter__(self) -> SqliteActivity:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def add(self, item: StoredActivity, since: str) -> bool:
        with self._file.transaction() as db:
            if item.kind == "download":
                same = db.execute(
                    "SELECT 1 FROM activity WHERE user = ? AND kind = 'download' AND time > ? AND device_id = ? "
                    "AND platform IS ? AND title_id IS ? AND homebrew IS ?",
                    (item.user, since, item.device_id, item.platform, item.title_id, item.homebrew),
                ).fetchone()
                if same is not None:
                    return False
            db.execute(
                f"INSERT INTO activity ({_COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",  # noqa: S608
                (
                    item.id,
                    item.user,
                    item.kind,
                    item.time,
                    item.device,
                    item.device_id,
                    item.platform,
                    item.title_id,
                    item.homebrew,
                    item.name,
                ),
            )
            db.execute(
                "DELETE FROM activity WHERE user = ? AND seq <= "
                "(SELECT seq FROM activity WHERE user = ? ORDER BY seq DESC LIMIT 1 OFFSET ?)",
                (item.user, item.user, ACTIVITY_LIMIT),
            )
        return True

    def activity(self, user: str, since: str) -> list[StoredActivity]:
        with self._file.lock:
            rows = self._file.db.execute(
                f"SELECT {_COLUMNS}, seq FROM activity WHERE user = ? AND time > ? ORDER BY seq DESC",  # noqa: S608
                (user, since),
            ).fetchall()
        return [_item(r) for r in rows]

    def purge(self, until: str) -> None:
        with self._file.transaction() as db:
            db.execute("DELETE FROM activity WHERE time <= ?", (until,))

    def forget(self, user: str) -> None:
        with self._file.transaction() as db:
            db.execute("DELETE FROM activity WHERE user = ?", (user,))
