"""Messages kept in a SQLite file (SPEC.md § 5.9): what `MemoryMessages` is, surviving a restart."""

from __future__ import annotations

import dataclasses
import json
import os
from collections.abc import Collection, Sequence

from lantern._base import JSONObject
from lantern.server._sqlite import SqliteFile, StoreSchemaError
from lantern.server.messages import Recipient, StoredImage, StoredMessage, Subject, Target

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

#: What came after the tables above, with the messages that hold more than a text. They are made when they are not
#: there, and the schema stays: a version that does not know them opens the file as before, reads the texts, and what
#: hangs on a message goes with it.
_ADDED = """
CREATE TABLE IF NOT EXISTS message_parts (
    message TEXT PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
    display TEXT,
    rich TEXT,
    image TEXT,
    actions TEXT
);
CREATE TABLE IF NOT EXISTS message_removed (
    message TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    user TEXT NOT NULL,
    PRIMARY KEY (message, user)
);
CREATE TABLE IF NOT EXISTS message_answers (
    message TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    user TEXT NOT NULL,
    choice TEXT NOT NULL,
    time TEXT NOT NULL,
    PRIMARY KEY (message, user)
);
CREATE TABLE IF NOT EXISTS message_seen (
    message TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    user TEXT NOT NULL,
    time TEXT NOT NULL,
    PRIMARY KEY (message, user)
);
CREATE TABLE IF NOT EXISTS message_views (user TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS message_images (
    sha256 TEXT PRIMARY KEY,
    type TEXT NOT NULL,
    width INTEGER NOT NULL,
    height INTEGER NOT NULL,
    size INTEGER NOT NULL,
    added TEXT NOT NULL,
    used INTEGER NOT NULL DEFAULT 0,
    data BLOB NOT NULL
)
"""

#: What came after those, in the same way: the messages chosen by telemetry, with their consoles as a JSON list.
_TARGETS = """
CREATE TABLE IF NOT EXISTS message_targets (
    message TEXT PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
    targets TEXT NOT NULL
)
"""

_COLUMNS = (
    "id, sender, by, user, client_id, created, body, language, reply_to, subject_kind, subject_platform, "
    "subject_ident, level, expires, author, device"
)


def _message(row: tuple[object, ...]) -> StoredMessage:
    def text(i: int) -> str | None:
        value = row[i]
        return value if isinstance(value, str) else None

    def objects(i: int) -> list[JSONObject] | None:
        value = text(i)
        return json.loads(value) if value is not None else None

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
        display=text(17),
        rich=objects(18),
        image=text(19),
        actions=objects(20),
    )


def _json(value: list[JSONObject] | None) -> str | None:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")) if value is not None else None


def _targets_text(targets: Sequence[Target]) -> str:
    return json.dumps([dataclasses.asdict(t) for t in targets], ensure_ascii=False, separators=(",", ":"))


class SqliteMessages:
    """The same messages as `MemoryMessages`, in a SQLite file; safe from several threads of one process."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self._file = SqliteFile(path, what="messages", schema=SCHEMA, tables=_TABLES, sentinel="messages")
        try:
            self._file.db.execute("PRAGMA foreign_keys = ON")  # an announcement's accounts go with it
            for last, tables in (("message_images", _ADDED), ("message_targets", _TARGETS)):
                made = self._file.db.execute("SELECT 1 FROM sqlite_master WHERE name = ?", (last,)).fetchone()
                if made is None:
                    with self._file.transaction() as db:
                        for statement in tables.split(";"):
                            db.execute(statement)
        except BaseException:
            self._file.close()
            raise

    def close(self) -> None:
        self._file.close()

    def __enter__(self) -> SqliteMessages:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _select(self, where: str, args: tuple[object, ...] = ()) -> list[StoredMessage]:
        with self._file.lock:
            rows = self._file.db.execute(
                f"SELECT {_COLUMNS}, seq, p.display, p.rich, p.image, p.actions FROM messages m "  # noqa: S608
                f"LEFT JOIN message_parts p ON p.message = m.id WHERE {where} ORDER BY seq",
                args,
            ).fetchall()
        return [_message(r) for r in rows]

    def add(
        self, message: StoredMessage, to: Sequence[str] = (), targets: Sequence[Target] | None = None
    ) -> StoredMessage:
        s = message.subject
        with self._file.transaction() as db:
            old = self.find(message.sender, message.by, message.client_id)
            if old is not None:
                return old
            if message.image is not None:
                used = db.execute("UPDATE message_images SET used = 1 WHERE sha256 = ?", (message.image,))
                if used.rowcount == 0:
                    raise LookupError("no such image")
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
            parts = (message.display, _json(message.rich), message.image, _json(message.actions))
            if any(p is not None for p in parts):
                db.execute("INSERT INTO message_parts VALUES (?, ?, ?, ?, ?)", (message.id, *parts))
            if targets is not None:
                db.execute("INSERT INTO message_targets VALUES (?, ?)", (message.id, _targets_text(targets)))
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
            gone = db.execute("DELETE FROM message_to WHERE message = ? AND user = ?", (message_id, user))
            if gone.rowcount:
                db.execute("INSERT INTO message_removed VALUES (?, ?)", (message_id, user))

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
            for table in ("to", "read", "removed", "answers", "seen", "views"):
                db.execute(f"DELETE FROM message_{table} WHERE user = ?", (user,))  # noqa: S608

    def answer(self, user: str, message_id: str, choice: str, time: str) -> bool:
        with self._file.transaction() as db:
            changed = db.execute(
                "INSERT INTO message_answers SELECT id, ?, ?, ? FROM messages WHERE id = ? ON CONFLICT(message, user) "
                "DO UPDATE SET choice = excluded.choice, time = excluded.time WHERE choice != excluded.choice",
                (user, choice, time, message_id),
            )
            return changed.rowcount > 0

    def answers(self, user: str) -> dict[str, str]:
        with self._file.lock:
            return dict(
                self._file.db.execute("SELECT message, choice FROM message_answers WHERE user = ?", (user,)).fetchall()
            )

    def share_views(self, user: str, share: bool) -> None:
        with self._file.transaction() as db:
            if share:
                db.execute("INSERT OR IGNORE INTO message_views VALUES (?)", (user,))
            else:
                db.execute("DELETE FROM message_views WHERE user = ?", (user,))
                db.execute("DELETE FROM message_seen WHERE user = ?", (user,))

    def shares_views(self, user: str) -> bool:
        with self._file.lock:
            found = self._file.db.execute("SELECT 1 FROM message_views WHERE user = ?", (user,)).fetchone()
        return found is not None

    def stop_views(self) -> None:
        with self._file.transaction() as db:
            db.execute("DELETE FROM message_views")
            db.execute("DELETE FROM message_seen")

    def saw(self, user: str, message_ids: Collection[str], time: str) -> None:
        with self._file.transaction() as db:
            if self.shares_views(user):
                db.executemany(
                    "INSERT INTO message_seen SELECT id, ?, ? FROM messages WHERE id = ? "
                    "ON CONFLICT(message, user) DO NOTHING",
                    [(user, time, i) for i in message_ids],
                )

    def recipients(self, message_id: str) -> list[Recipient]:
        with self._file.lock:
            rows = self._file.db.execute(
                "SELECT u.user, v.user IS NOT NULL, s.time, a.choice, a.time FROM ("
                "SELECT user FROM messages WHERE id = :id AND user IS NOT NULL UNION "
                "SELECT user FROM message_to WHERE message = :id UNION "
                "SELECT user FROM message_removed WHERE message = :id) u "
                "LEFT JOIN message_views v ON v.user = u.user "
                "LEFT JOIN message_seen s ON s.message = :id AND s.user = u.user "
                "LEFT JOIN message_answers a ON a.message = :id AND a.user = u.user ORDER BY u.user",
                {"id": message_id},
            ).fetchall()
        return [Recipient(user, bool(views), seen, choice, time) for user, views, seen, choice, time in rows]

    def targets(self, user: str | None = None) -> dict[str, list[Target]]:
        with self._file.lock:
            rows = self._file.db.execute(
                "SELECT t.message, t.targets FROM message_targets t JOIN messages m ON m.id = t.message "
                "WHERE ?1 IS NULL OR m.user = ?1",
                (user,),
            ).fetchall()
        return {i: [Target(t["console"], t["homebrew"], t["device"]) for t in json.loads(text)] for i, text in rows}

    def untarget(self, user: str | None = None, console: str | None = None, homebrew: str | None = None) -> None:
        with self._file.transaction() as db:
            for i, found in self.targets(user).items():
                left = [t for t in found if user and (t.console, t.homebrew) != (console, homebrew)]
                if len(left) != len(found):
                    db.execute("UPDATE message_targets SET targets = ? WHERE message = ?", (_targets_text(left), i))

    def keep_image(self, image: StoredImage, data: bytes, time: str) -> None:
        with self._file.transaction() as db:
            db.execute(
                "INSERT INTO message_images (sha256, type, width, height, size, added, data) "
                "VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(sha256) DO UPDATE SET added = excluded.added",
                (image.sha256, image.type, image.width, image.height, image.size, time, data),
            )

    def image(self, sha256: str) -> StoredImage | None:
        with self._file.lock:
            row = self._file.db.execute(
                "SELECT sha256, type, width, height, size FROM message_images WHERE sha256 = ?", (sha256,)
            ).fetchone()
        return StoredImage(*row) if row is not None else None

    def image_data(self, sha256: str) -> bytes | None:
        with self._file.lock:
            row = self._file.db.execute("SELECT data FROM message_images WHERE sha256 = ?", (sha256,)).fetchone()
        return bytes(row[0]) if row is not None else None

    def sweep_images(self, before: str) -> None:
        with self._file.transaction() as db:
            db.execute(
                "DELETE FROM message_images WHERE (used OR added < ?) AND NOT EXISTS "
                "(SELECT 1 FROM message_parts p WHERE p.image = message_images.sha256)",
                (before,),
            )
