"""Messages between an account and the administrators (SPEC.md § 5.9), on the server's side: what LanternApp keeps
of the conversations.

`MessageStore` is what LanternApp needs; `MemoryMessages` keeps them in memory, `SqliteMessages`
(sqlite_messages.py) in a file. LanternApp does the protocol's work: the text's form, the limits, a `client_id`
sent again, the events (§ 18.2), what is read, and erasing what is old. A server's own pages answer with
`LanternApp.write_message()`. What a message may hold beyond its text is in message_parts.py.
"""

from __future__ import annotations

import dataclasses
import re
import secrets
import threading
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from typing import Protocol

from lantern._base import JSONObject
from lantern.messages import LEVELS

#: A message's `client_id` (SPEC.md § 5.9).
CLIENT_ID = re.compile(r"^[A-Za-z0-9_-]{16,64}\Z")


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
    whose conversation it is in, None for an announcement; `seq` is its order, which the store gives. `display`, `rich`,
    `image` (the SHA-256 of one kept) and `actions` are what an administrator's message holds beyond its text, in the
    text's own form."""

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
    display: str | None = None
    rich: list[JSONObject] | None = None
    image: str | None = None
    actions: list[JSONObject] | None = None

    def same_content(self, other: StoredMessage) -> bool:
        """Whether both say the same thing to the same account: what a `client_id` sent again must do (L-5.9-9)."""
        keys: tuple[str, ...] = ("user", "body", "language", "reply_to", "subject", "level", "expires", "author")
        keys += ("display", "rich", "image", "actions")
        return all(getattr(self, k) == getattr(other, k) for k in keys)

    def administered(self, level: str, expires: str | None, author: str | None) -> StoredMessage:
        """With what the administrators alone may say (L-5.9-11)."""
        return dataclasses.replace(self, level=level, expires=expires, author=author)

    def sent_from(self, device: str | None) -> StoredMessage:
        """With the name of the device that sent it, which the server takes from its token (L-5.9-4)."""
        return dataclasses.replace(self, device=device)


@dataclass(frozen=True)
class StoredImage:
    """What is kept of a message's image, its bytes apart."""

    sha256: str
    type: str
    width: int
    height: int
    size: int


@dataclass(frozen=True)
class Recipient:
    """An account a message of the server was written to. `views`: whether it says which messages it saw; `seen`: when
    it first saw this one; `choice` and `answered`: its last answer, and when. Times are to the minute."""

    user: str
    views: bool = False
    seen: str | None = None
    choice: str | None = None
    answered: str | None = None


@dataclass(frozen=True)
class Target:
    """A console a message was chosen for by its telemetry (L-5.9-48): `console` and `homebrew`, those of its entry
    (SPEC.md § 5.10), and `device`, the name of the device that sent it."""

    console: str
    homebrew: str
    device: str


class MessageStore(Protocol):
    """What LanternApp keeps of messages. Every method is called under LanternApp's lock of messages. Times are
    RFC 3339, in UTC, to the second: they compare as texts."""

    def add(
        self, message: StoredMessage, to: Sequence[str] = (), targets: Sequence[Target] | None = None
    ) -> StoredMessage:
        """Keeps a message as the newest, and gives it with its `seq`; `to`: the accounts an announcement reaches,
        those that exist now (L-5.9-17); `targets`: the consoles it was chosen for by their telemetry, None for a
        message that was not. When the same `sender` and `by` already have one with this `client_id`,
        gives that one and keeps nothing. LookupError, and nothing kept, for an `image` the store does not have."""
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
        """Removes a message from the account's view alone (L-5.9-15): `recipients()` still gives the account."""
        ...

    def trim(self, user: str | None, kept: int) -> None:
        """Erases the oldest beyond `kept` of an account's conversation, or of the announcements (None)."""
        ...

    def purge(self, until: str, now: str) -> None:
        """Erases what was created at `until` or before, and what expired at `now` or before (L-5.9-19)."""
        ...

    def forget(self, user: str) -> None:
        """Erases an account's conversation, what it read, saw and answered, whether it shares its views, and its place
        among an announcement's accounts, so that one made later with its name does not see it (SPEC.md § 5.7)."""
        ...

    # What a message holds beyond its text. Answers and views go with their message.

    def answer(self, user: str, message_id: str, choice: str, time: str) -> bool:
        """Keeps the account's answer to a message in place of the one before (L-5.9-46); False, and nothing changed,
        when it is the same choice or there is no such message."""
        ...

    def answers(self, user: str) -> Mapping[str, str]:
        """The account's choices, by the id of the message."""
        ...

    def share_views(self, user: str, share: bool) -> None:
        """The account agrees to say which messages it saw, or stops: every view of it is then erased (L-5.9-58)."""
        ...

    def shares_views(self, user: str) -> bool:
        """Whether it agreed; False at first (L-5.9-53)."""
        ...

    def stop_views(self) -> None:
        """Erases every view, and every agreement to give them (L-5.9-58)."""
        ...

    def saw(self, user: str, message_ids: Collection[str], time: str) -> None:
        """Keeps when the account first saw these messages, all of its view; nothing for one that does not share it
        (L-5.9-57)."""
        ...

    def recipients(self, message_id: str) -> Sequence[Recipient]:
        """The accounts a message was written to, by name, those that removed it included."""
        ...

    def targets(self, user: str | None = None) -> Mapping[str, Sequence[Target]]:
        """The consoles for which the messages chosen by telemetry were, by the id of the message: those of an
        account's conversation, or every one. A message whose consoles all stopped is there, with none."""
        ...

    def untarget(self, user: str | None = None, console: str | None = None, homebrew: str | None = None) -> None:
        """Takes a console, by its entry, out of the targets of its account's messages, which stay (L-5.9-51); without
        `user`, every console of everyone's."""
        ...

    def keep_image(self, image: StoredImage, data: bytes, time: str) -> None:
        """Keeps an image a message may name; one already kept has just come again (L-5.9-36)."""
        ...

    def image(self, sha256: str) -> StoredImage | None:
        """What is kept of an image."""
        ...

    def image_data(self, sha256: str) -> bytes | None:
        """Its bytes."""
        ...

    def sweep_images(self, before: str) -> None:
        """Erases the images whose last message is gone, and those that came before `before` and that no message ever
        named."""
        ...


class MemoryMessages:
    """Messages held in memory."""

    def __init__(self) -> None:
        self._messages: list[StoredMessage] = []  # the oldest first
        self._to: dict[str, set[str]] = {}  # an announcement's accounts, by its id
        self._hidden: set[str] = set()
        self._read: dict[str, int] = {}
        self._removed: dict[str, set[str]] = {}  # the accounts that removed an announcement, by its id
        self._answers: dict[str, dict[str, tuple[str, str]]] = {}  # by message, then by account
        self._seen: dict[str, dict[str, str]] = {}
        self._views: set[str] = set()
        self._targets: dict[str, list[Target]] = {}  # of the messages chosen by telemetry, by their id
        self._images: dict[str, tuple[StoredImage, bytes, str]] = {}  # with when each came last
        self._used: set[str] = set()  # the images a message named
        self._seq = 0
        self._lock = threading.RLock()

    def add(
        self, message: StoredMessage, to: Sequence[str] = (), targets: Sequence[Target] | None = None
    ) -> StoredMessage:
        with self._lock:
            old = self.find(message.sender, message.by, message.client_id)
            if old is not None:
                return old
            if message.image is not None:
                if message.image not in self._images:
                    raise LookupError("no such image")
                self._used.add(message.image)
            self._seq += 1
            kept = dataclasses.replace(message, seq=self._seq)
            self._messages.append(kept)
            if kept.user is None:
                self._to[kept.id] = set(to)
            if targets is not None:
                self._targets[kept.id] = [*targets]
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
                if user in self._to[message_id]:
                    self._to[message_id].discard(user)
                    self._removed.setdefault(message_id, set()).add(user)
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
            self._views.discard(user)
            for accounts in (*self._to.values(), *self._removed.values()):
                accounts.discard(user)
            for answers in self._answers.values():
                answers.pop(user, None)
            for seen in self._seen.values():
                seen.pop(user, None)

    def answer(self, user: str, message_id: str, choice: str, time: str) -> bool:
        with self._lock:
            if all(m.id != message_id for m in self._messages):
                return False
            answers = self._answers.setdefault(message_id, {})
            if user in answers and answers[user][0] == choice:
                return False
            answers[user] = choice, time
            return True

    def answers(self, user: str) -> dict[str, str]:
        with self._lock:
            return {m: answers[user][0] for m, answers in self._answers.items() if user in answers}

    def share_views(self, user: str, share: bool) -> None:
        with self._lock:
            if share:
                self._views.add(user)
                return
            self._views.discard(user)
            for seen in self._seen.values():
                seen.pop(user, None)

    def shares_views(self, user: str) -> bool:
        with self._lock:
            return user in self._views

    def stop_views(self) -> None:
        with self._lock:
            self._views.clear()
            self._seen.clear()

    def saw(self, user: str, message_ids: Collection[str], time: str) -> None:
        with self._lock:
            if user in self._views:
                for i in {m.id for m in self._messages} & set(message_ids):
                    self._seen.setdefault(i, {}).setdefault(user, time)

    def recipients(self, message_id: str) -> list[Recipient]:
        with self._lock:
            found = next((m for m in self._messages if m.id == message_id), None)
            if found is None:
                return []
            users = self._to[found.id] | self._removed.get(found.id, set()) if found.user is None else {found.user}
            seen, answers = self._seen.get(found.id, {}), self._answers.get(found.id, {})
            return [Recipient(u, u in self._views, seen.get(u), *answers.get(u, (None, None))) for u in sorted(users)]

    def targets(self, user: str | None = None) -> dict[str, list[Target]]:
        with self._lock:
            return {m.id: [*self._targets[m.id]] for m in self.every(user) if m.id in self._targets}

    def untarget(self, user: str | None = None, console: str | None = None, homebrew: str | None = None) -> None:
        with self._lock:
            for i, found in self.targets(user).items():
                self._targets[i] = [t for t in found if user and (t.console, t.homebrew) != (console, homebrew)]

    def keep_image(self, image: StoredImage, data: bytes, time: str) -> None:
        with self._lock:
            self._images[image.sha256] = image, data, time

    def image(self, sha256: str) -> StoredImage | None:
        with self._lock:
            found = self._images.get(sha256)
            return found[0] if found is not None else None

    def image_data(self, sha256: str) -> bytes | None:
        with self._lock:
            found = self._images.get(sha256)
            return found[1] if found is not None else None

    def sweep_images(self, before: str) -> None:
        with self._lock:
            held = {m.image for m in self._messages}
            for sha256, (_, _, came) in [*self._images.items()]:
                if sha256 not in held and (sha256 in self._used or came < before):
                    del self._images[sha256]
                    self._used.discard(sha256)

    def _drop(self, ids: set[str]) -> None:
        if ids:
            self._messages = [m for m in self._messages if m.id not in ids]
            self._hidden -= ids
            for i in ids:
                for by_message in (self._to, self._removed, self._answers, self._seen, self._targets):
                    by_message.pop(i, None)


__all__ = [
    "CLIENT_ID",
    "LEVELS",
    "MemoryMessages",
    "MessageLimits",
    "MessageStore",
    "Recipient",
    "StoredImage",
    "StoredMessage",
    "Subject",
    "Target",
    "new_message_id",
]
