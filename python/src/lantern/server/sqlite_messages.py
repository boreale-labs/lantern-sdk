"""Messages kept in a SQLite file (SPEC.md § 5.9): what `MemoryMessages` is, surviving a restart."""

from __future__ import annotations

import os
from collections.abc import Sequence

from lantern.server._sqlite import SqliteFile, StoreSchemaError
from lantern.server.messages import StoredMessage, Subject

__all__ = ["SCHEMA", "MessagesSchemaError", "SqliteMessages"]

#: The schema this version writes (SQLite's `user_version`).
SCHEMA = 1

MessagesSchemaError = StoreSchemaError

_TABLES = """
CREATE TABLE messages (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    sender TEXT NOT NULL,
    by TEXT NOT NULL,
    user TEXT,
    client_id TEXT NOT NULL,
    created TEXT NOT NULL,
    body TEXT NOT NULL,
    language TEXT,
    reply_to TEXT,
    subject_kind TEXT,
    subject_platform TEXT,
    subject_ident TEXT,
    level TEXT,
    expires TEXT,
    author TEXT,
    device TEXT,
    hidden INTEGER NOT NULL DEFAULT 0,
    UNIQUE (sender, by, client_id)
);
CREATE INDEX messages_by_user ON messages(user, seq);
CREATE TABLE message_to (
    message TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    user TEXT NOT NULL,
    PRIMARY KEY (message, user)
);
CREATE INDEX message_to_by_user ON message_to(user);
CREATE TABLE message_read (user TEXT PRIMARY KEY, seq INTEGER NOT NULL)
"""

_COLUMNS = (
    "id, sender, by, user, client_id, created, body, language, reply_to, subject_kind, subject_platform, "
    "subject_ident, level, expires, author, device"
)


def _message(row: tuple[object, ...]) -> StoredMessage:
    def text(i: int) -> str | None:
        value = row[i]
        return value if isinstance(value, str) else None

    kind, platform, ident = text(9), text(10), text(11)
    return StoredMessage(
        id=str(row[0]),
        sender=str(row[1]),
        by=str(row[2]),
        user=text(3),
        client_id=str(row[4]),
        created=str(row[5]),
        body=str(row[6]),
        language=text(7),
        reply_to=text(8),
        subject=Subject(kind, platform, ident) if kind and platform and ident else None,
        level=text(12),
        expires=text(13),
        author=text(14),
        device=text(15),
        seq=int(str(row[16])),
    )


class SqliteMessages:
    """The same messages as `MemoryMessages`, in a SQLite file; safe from several threads of one process."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self._file = SqliteFile(path, what="messages", schema=SCHEMA, tables=_TABLES, sentinel="messages")
        self._file.db.execute("PRAGMA foreign_keys = ON")  # an announcement's accounts go with it

    def close(self) -> None:
        self._file.close()

    def __enter__(self) -> SqliteMessages:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _select(self, where: str, args: tuple[object, ...] = ()) -> list[StoredMessage]:
        with self._file.lock:
            rows = self._file.db.execute(
                f"SELECT {_COLUMNS}, seq FROM messages m WHERE {where} ORDER BY seq",  # noqa: S608
                args,
            ).fetchall()
        return [_message(r) for r in rows]

    def add(self, message: StoredMessage, to: Sequence[str] = ()) -> StoredMessage:
        s = message.subject
        with self._file.transaction() as db:
            old = self.find(message.sender, message.by, message.client_id)
            if old is not None:
                return old
            db.execute(
                f"INSERT INTO messages ({_COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",  # noqa: S608
                (
                    message.id,
                    message.sender,
                    message.by,
                    message.user,
                    message.client_id,
                    message.created,
                    message.body,
                    message.language,
                    message.reply_to,
                    s.kind if s else None,
                    s.platform if s else None,
                    s.ident if s else None,
                    message.level,
                    message.expires,
                    message.author,
                    message.device,
                ),
            )
            if message.user is None:
                db.executemany("INSERT INTO message_to VALUES (?, ?)", [(message.id, u) for u in dict.fromkeys(to)])
            return self._select("id = ?", (message.id,))[0]

    def find(self, sender: str, by: str, client_id: str) -> StoredMessage | None:
        found = self._select("sender = ? AND by = ? AND client_id = ?", (sender, by, client_id))
        return found[0] if found else None

    def view(self, user: str) -> list[StoredMessage]:
        return self._select(
            "(user = ? AND NOT hidden) OR "
            "(user IS NULL AND EXISTS (SELECT 1 FROM message_to t WHERE t.message = m.id AND t.user = ?))",
            (user, user),
        )

    def every(self, user: str | None = None) -> list[StoredMessage]:
        return self._select("1") if user is None else self._select("user = ?", (user,))

    def read_up_to(self, user: str) -> int:
        with self._file.lock:
            row = self._file.db.execute("SELECT seq FROM message_read WHERE user = ?", (user,)).fetchone()
        return int(row[0]) if row is not None else 0

    def mark_read(self, user: str, seq: int) -> bool:
        with self._file.transaction() as db:
            if seq <= self.read_up_to(user):
                return False
            db.execute(
                "INSERT INTO message_read VALUES (?, ?) ON CONFLICT(user) DO UPDATE SET seq = excluded.seq",
                (user, seq),
            )
        return True

    def hide(self, user: str, message_id: str) -> None:
        with self._file.transaction() as db:
            db.execute("UPDATE messages SET hidden = 1 WHERE id = ? AND user = ?", (message_id, user))
            db.execute("DELETE FROM message_to WHERE message = ? AND user = ?", (message_id, user))

    def trim(self, user: str | None, kept: int) -> None:
        with self._file.transaction() as db:
            db.execute(
                "DELETE FROM messages WHERE user IS ? AND seq <= "
                "(SELECT seq FROM messages WHERE user IS ? ORDER BY seq DESC LIMIT 1 OFFSET ?)",
                (user, user, kept),
            )

    def purge(self, until: str, now: str) -> None:
        with self._file.transaction() as db:
            db.execute("DELETE FROM messages WHERE created <= ? OR expires <= ?", (until, now))

    def forget(self, user: str) -> None:
        with self._file.transaction() as db:
            db.execute("DELETE FROM messages WHERE user = ?", (user,))
            db.execute("DELETE FROM message_to WHERE user = ?", (user,))
            db.execute("DELETE FROM message_read WHERE user = ?", (user,))
