"""Messages between an account and the administrators (SPEC.md § 5.9), on the server's side: what LanternApp keeps
of the conversations.

`MessageStore` is what LanternApp needs; `MemoryMessages` keeps them in memory, `SqliteMessages`
(sqlite_messages.py) in a file. LanternApp does the protocol's work: the text's form, the limits, a `client_id`
sent again, the events (§ 18.2), what is read, and erasing what is old. A server's own pages answer with
`LanternApp.write_message()`.
"""

from __future__ import annotations

import dataclasses
import re
import secrets
import threading
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol

#: A message's `client_id` (SPEC.md § 5.9).
CLIENT_ID = re.compile(r"^[A-Za-z0-9_-]{16,64}\Z")
#: The levels of a server's message.
LEVELS = ("info", "important")


def new_message_id() -> str:
    return "m_" + secrets.token_urlsafe(9)


@dataclass(frozen=True)
class MessageLimits:
    """`limits.message_size` (the bytes of UTF-8 of a body), `.messages_per_minute` and `.messages_per_day` (what one
    account may write, all its devices together), `.messages_kept` (per conversation, and as many announcements) and
    `.message_days` (L-5.9-18)."""

    size: int = 2048
    per_minute: int = 10
    per_day: int = 100
    kept: int = 500
    days: int = 90

    def __post_init__(self) -> None:
        if not (
            512 <= self.size <= 4096
            and self.per_minute >= 1
            and self.per_day >= 1
            and self.kept >= 1
            and 1 <= self.days <= 365
        ):
            raise ValueError(
                "message limits: size 512 to 4096, per_minute, per_day and kept 1 or more, days 1 to 365 "
                "(SPEC.md § 5.9)"
            )


@dataclass(frozen=True)
class Subject:
    """What a message is about: `kind` is title or homebrew, `ident` its title id or its homebrew's id."""

    kind: str
    platform: str
    ident: str


@dataclass(frozen=True)
class StoredMessage:
    """A message, as kept. `sender` is `account` or `server`, `by` the account that wrote it, `user` the account
    whose conversation it is in, None for an announcement; `seq` is its order, which the store gives."""

    id: str
    sender: str
    by: str
    user: str | None
    client_id: str
    created: str
    body: str
    language: str | None = None
    reply_to: str | None = None
    subject: Subject | None = None
    level: str | None = None
    expires: str | None = None
    author: str | None = None
    device: str | None = None
    seq: int = 0

    def same_content(self, other: StoredMessage) -> bool:
        """Whether both say the same thing to the same account: what a `client_id` sent again must do (L-5.9-9)."""
        keys = ("user", "body", "language", "reply_to", "subject", "level", "expires", "author")
        return all(getattr(self, k) == getattr(other, k) for k in keys)

    def administered(self, level: str, expires: str | None, author: str | None) -> StoredMessage:
        """With what the administrators alone may say (L-5.9-11)."""
        return dataclasses.replace(self, level=level, expires=expires, author=author)

    def sent_from(self, device: str | None) -> StoredMessage:
        """With the name of the device that sent it, which the server takes from its token (L-5.9-4)."""
        return dataclasses.replace(self, device=device)


class MessageStore(Protocol):
    """What LanternApp keeps of messages. Every method is called under LanternApp's lock of messages. Times are
    RFC 3339, in UTC, to the second: they compare as texts."""

    def add(self, message: StoredMessage, to: Sequence[str] = ()) -> StoredMessage:
        """Keeps a message as the newest, and gives it with its `seq`; `to`: the accounts an announcement reaches,
        those that exist now (L-5.9-17). When the same `sender` and `by` already have one with this `client_id`,
        gives that one and keeps nothing."""
        ...

    def find(self, sender: str, by: str, client_id: str) -> StoredMessage | None:
        """The message a sender wrote with this `client_id`."""
        ...

    def view(self, user: str) -> Sequence[StoredMessage]:
        """What an account sees, the oldest first: its conversation without what it removed, and the announcements
        that reached it."""
        ...

    def every(self, user: str | None = None) -> Sequence[StoredMessage]:
        """What the administrators see, the oldest first: everything, or one account's conversation (without the
        announcements), with what the account removed from its own view."""
        ...

    def read_up_to(self, user: str) -> int:
        """The `seq` up to which an account has read; 0 at first."""
        ...

    def mark_read(self, user: str, seq: int) -> bool:
        """Read up to `seq`; False, and nothing changed, when the account had read as far (L-5.9-14)."""
        ...

    def hide(self, user: str, message_id: str) -> None:
        """Removes a message from the account's view alone (L-5.9-15)."""
        ...

    def trim(self, user: str | None, kept: int) -> None:
        """Erases the oldest beyond `kept` of an account's conversation, or of the announcements (None)."""
        ...

    def purge(self, until: str, now: str) -> None:
        """Erases what was created at `until` or before, and what expired at `now` or before (L-5.9-19)."""
        ...

    def forget(self, user: str) -> None:
        """Erases an account's conversation, what it read, and its place among an announcement's accounts, so that
        one made later with its name does not see it (SPEC.md § 5.7)."""
        ...


class MemoryMessages:
    """Messages held in memory."""

    def __init__(self) -> None:
        self._messages: list[StoredMessage] = []  # the oldest first
        self._to: dict[str, set[str]] = {}  # an announcement's accounts, by its id
        self._hidden: set[str] = set()
        self._read: dict[str, int] = {}
        self._seq = 0
        self._lock = threading.RLock()

    def add(self, message: StoredMessage, to: Sequence[str] = ()) -> StoredMessage:
        with self._lock:
            old = self.find(message.sender, message.by, message.client_id)
            if old is not None:
                return old
            self._seq += 1
            kept = dataclasses.replace(message, seq=self._seq)
            self._messages.append(kept)
            if kept.user is None:
                self._to[kept.id] = set(to)
            return kept

    def find(self, sender: str, by: str, client_id: str) -> StoredMessage | None:
        with self._lock:
            return next(
                (m for m in self._messages if (m.sender, m.by, m.client_id) == (sender, by, client_id)),
                None,
            )

    def view(self, user: str) -> list[StoredMessage]:
        with self._lock:
            return [
                m
                for m in self._messages
                if (user in self._to[m.id] if m.user is None else m.user == user and m.id not in self._hidden)
            ]

    def every(self, user: str | None = None) -> list[StoredMessage]:
        with self._lock:
            return [m for m in self._messages if user is None or m.user == user]

    def read_up_to(self, user: str) -> int:
        with self._lock:
            return self._read.get(user, 0)

    def mark_read(self, user: str, seq: int) -> bool:
        with self._lock:
            if seq <= self._read.get(user, 0):
                return False
            self._read[user] = seq
            return True

    def hide(self, user: str, message_id: str) -> None:
        with self._lock:
            if message_id in self._to:
                self._to[message_id].discard(user)
            elif any(m.id == message_id and m.user == user for m in self._messages):
                self._hidden.add(message_id)

    def trim(self, user: str | None, kept: int) -> None:
        with self._lock:
            same = [m.id for m in self._messages if m.user == user]
            self._drop(set(same[:-kept]))

    def purge(self, until: str, now: str) -> None:
        with self._lock:
            old = {m.id for m in self._messages if m.created <= until or (m.expires is not None and m.expires <= now)}
            self._drop(old)

    def forget(self, user: str) -> None:
        with self._lock:
            self._drop({m.id for m in self._messages if m.user == user})
            self._read.pop(user, None)
            for accounts in self._to.values():
                accounts.discard(user)

    def _drop(self, ids: set[str]) -> None:
        if ids:
            self._messages = [m for m in self._messages if m.id not in ids]
            self._hidden -= ids
            for i in ids:
                self._to.pop(i, None)


__all__ = [
    "CLIENT_ID",
    "LEVELS",
    "MemoryMessages",
    "MessageLimits",
    "MessageStore",
    "StoredMessage",
    "Subject",
    "new_message_id",
]
