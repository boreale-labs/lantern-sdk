"""Telemetry kept in a SQLite file (SPEC.md § 5.10): what `MemoryTelemetry` is, surviving a restart.

What is erased is erased from the file too: its pages are overwritten, and its log emptied. Keep the file out of the
server's own backups, which would bring back what a person erased (L-5.10-40).
"""

from __future__ import annotations

import json
import os
import sqlite3
from collections.abc import Sequence
from dataclasses import replace

from lantern._base import JSONObject
from lantern.server._sqlite import SqliteFile, StoreSchemaError
from lantern.server.telemetry import StoredTelemetry, TelemetryHistory, compact

__all__ = ["SCHEMA", "SqliteTelemetry", "TelemetrySchemaError"]

#: The schema this version writes (SQLite's `user_version`).
SCHEMA = 1

TelemetrySchemaError = StoreSchemaError

_TABLES = """
CREATE TABLE telemetry (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    user TEXT NOT NULL,
    console TEXT NOT NULL,
    homebrew TEXT NOT NULL,
    platform TEXT NOT NULL,
    consent TEXT NOT NULL,
    received TEXT NOT NULL,
    device TEXT NOT NULL,
    device_id TEXT NOT NULL,
    uses TEXT NOT NULL,
    sections TEXT NOT NULL,
    refused TEXT NOT NULL,
    stopped TEXT NOT NULL,
    size INTEGER NOT NULL,
    since TEXT,
    history_days INTEGER,
    history_size INTEGER NOT NULL,
    document TEXT NOT NULL,
    history TEXT,
    UNIQUE (user, console, homebrew)
);
CREATE TABLE telemetry_ended (
    user TEXT NOT NULL,
    console TEXT NOT NULL,
    homebrew TEXT NOT NULL,
    consent TEXT NOT NULL,
    PRIMARY KEY (user, console, homebrew)
)
"""

#: What the rankings add, to a new file as to one made before them. The schema stays the same: who does not know them
#: reads the file all the same.
_RANKINGS = (
    "ALTER TABLE telemetry ADD COLUMN rankings_accounts INTEGER",
    "CREATE TABLE telemetry_rankings (one INTEGER PRIMARY KEY CHECK (one = 1), rankings TEXT NOT NULL)",
)

_COLUMNS = (
    "user, console, homebrew, platform, consent, received, device, device_id, uses, sections, refused, stopped, size, "
    "since, history_days, history_size, rankings_accounts"
)
_KEY = "user = ? AND console = ? AND homebrew = ?"


def _entry(row: tuple[object, ...]) -> StoredTelemetry:
    def words(i: int) -> tuple[str, ...]:
        return tuple(str(row[i]).split())

    return StoredTelemetry(
        user=str(row[0]),
        console=str(row[1]),
        homebrew=str(row[2]),
        platform=str(row[3]),
        consent=str(row[4]),
        received=str(row[5]),
        device=str(row[6]),
        device_id=str(row[7]),
        uses=words(8),
        sections=words(9),
        refused=words(10),
        stopped=words(11),
        size=int(str(row[12])),
        since=None if row[13] is None else str(row[13]),
        history_days=None if row[14] is None else int(str(row[14])),
        history_size=int(str(row[15])),
        rankings_accounts=None if row[16] is None else int(str(row[16])),
        seq=int(str(row[17])),
    )


class SqliteTelemetry:
    """The same telemetry as `MemoryTelemetry`, in a SQLite file; safe from several threads of one process."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self._file = SqliteFile(path, what="telemetry", schema=SCHEMA, tables=_TABLES, sentinel="telemetry")
        self._file.db.execute("PRAGMA secure_delete = ON").fetchall()
        self._add_rankings()

    def _add_rankings(self) -> None:
        with self._file.lock:
            if self._ranked():
                return
        with self._file.transaction() as db:
            if not self._ranked():  # another process may have done it meanwhile
                for statement in _RANKINGS:
                    db.execute(statement)

    def _ranked(self) -> bool:
        found = self._file.db.execute("SELECT 1 FROM sqlite_master WHERE name = 'telemetry_rankings'")
        return found.fetchone() is not None

    def close(self) -> None:
        self._file.close()

    def __enter__(self) -> SqliteTelemetry:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _empty_log(self) -> None:
        """What was erased leaves the write-ahead log too; another connection that reads puts it off, no more."""
        with self._file.lock:
            self._file.db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()

    def _one(self, columns: str, table: str, key: tuple[str, str, str]) -> str | None:
        with self._file.lock:
            row = self._file.db.execute(f"SELECT {columns} FROM {table} WHERE {_KEY}", key).fetchone()  # noqa: S608
        return None if row is None or row[0] is None else str(row[0])

    def entries(self, user: str | None = None) -> Sequence[StoredTelemetry]:
        where, args = ("WHERE user = ?", (user,)) if user is not None else ("", ())
        with self._file.lock:
            rows = self._file.db.execute(
                f"SELECT {_COLUMNS}, seq FROM telemetry {where} ORDER BY seq",  # noqa: S608
                args,
            ).fetchall()
        return [_entry(r) for r in rows]

    def document(self, key: tuple[str, str, str]) -> JSONObject | None:
        text = self._one("document", "telemetry", key)
        return None if text is None else _loaded(text)

    def history(self, key: tuple[str, str, str]) -> TelemetryHistory | None:
        text = self._one("history", "telemetry", key)
        return None if text is None else TelemetryHistory.from_json(_loaded(text))

    def save(self, entry: StoredTelemetry, document: JSONObject, history: TelemetryHistory | None) -> StoredTelemetry:
        values = (
            *entry.key,
            entry.platform,
            entry.consent,
            entry.received,
            entry.device,
            entry.device_id,
            *(" ".join(words) for words in (entry.uses, entry.sections, entry.refused, entry.stopped)),
            entry.size,
            entry.since,
            entry.history_days,
            entry.history_size,
            entry.rankings_accounts,
            compact(document),
            compact(history.to_json()) if history is not None else None,
            entry.seq or None,
        )
        with self._file.transaction() as db:
            self._erase(db, entry.key)
            made = db.execute(
                f"INSERT INTO telemetry ({_COLUMNS}, document, history, seq) VALUES ({', '.join('?' * len(values))})",  # noqa: S608
                values,
            )
            seq = made.lastrowid
        self._empty_log()
        return replace(entry, seq=int(seq or 0))

    @staticmethod
    def _erase(db: sqlite3.Connection, key: tuple[str, str, str]) -> None:
        for table in ("telemetry", "telemetry_ended"):
            db.execute(f"DELETE FROM {table} WHERE {_KEY}", key)  # noqa: S608

    def drop(self, key: tuple[str, str, str], ended: str | None = None) -> None:
        with self._file.transaction() as db:
            db.execute(f"DELETE FROM telemetry WHERE {_KEY}", key)  # noqa: S608
            if ended is not None:
                db.execute("INSERT OR REPLACE INTO telemetry_ended VALUES (?, ?, ?, ?)", (*key, ended))
        self._empty_log()

    def ended(self, key: tuple[str, str, str]) -> str | None:
        return self._one("consent", "telemetry_ended", key)

    def forget(self, user: str) -> None:
        with self._file.transaction() as db:
            for table in ("telemetry", "telemetry_ended"):
                db.execute(f"DELETE FROM {table} WHERE user = ?", (user,))  # noqa: S608
        self._empty_log()

    def rankings(self) -> JSONObject | None:
        with self._file.lock:
            row = self._file.db.execute("SELECT rankings FROM telemetry_rankings").fetchone()
        return None if row is None else _loaded(str(row[0]))

    def keep_rankings(self, rankings: JSONObject | None) -> None:
        with self._file.transaction() as db:
            db.execute("DELETE FROM telemetry_rankings")
            if rankings is not None:
                db.execute("INSERT INTO telemetry_rankings VALUES (1, ?)", (compact(rankings),))
        self._empty_log()


def _loaded(text: str) -> JSONObject:
    doc: JSONObject = json.loads(text)
    return doc
