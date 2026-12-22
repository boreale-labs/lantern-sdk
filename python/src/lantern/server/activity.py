"""What an account's devices did (SPEC.md § 5.8), on the server's side: what LanternApp remembers for the account
to read and erase.

`ActivityStore` is what LanternApp needs; `MemoryActivity` keeps it in memory, `SqliteActivity`
(sqlite_activity.py) in a file. LanternApp does the protocol's work: it notes a pairing, a sign-out, a file read,
a backup and a request as they happen, keeps one download per device and per title or homebrew within a day
(L-5.8-11), erases what is older than `activity_days` (L-5.8-12), and forgets an account that is deleted.

What is kept holds no address, key or token (L-5.8-4): a device's name and id, and the title.
"""

from __future__ import annotations

import dataclasses
import secrets
import threading
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol

from lantern._base import JSONObject

#: The items kept per account, the oldest erased beyond.
ACTIVITY_LIMIT = 1000
#: How many days a server may keep an item (SPEC.md § 5.8), and a fair default.
ACTIVITY_DAYS_LIMIT = 90
ACTIVITY_DAYS = 30


def new_activity_id() -> str:
    return "a_" + secrets.token_urlsafe(9)


@dataclass(frozen=True)
class StoredActivity:
    """An item, as kept: `device_id` and `seq` (its order, which the store gives) beside what clients read."""

    id: str
    user: str
    kind: str
    time: str
    device: str
    device_id: str
    platform: str | None = None
    title_id: str | None = None
    homebrew: str | None = None
    name: str | None = None
    seq: int = 0

    def same_download(self, other: StoredActivity) -> bool:
        """Whether both are a download of the same thing by the same device."""
        keys = ("user", "kind", "device_id", "platform", "title_id", "homebrew")
        return self.kind == "download" and all(getattr(self, k) == getattr(other, k) for k in keys)

    def to_json(self) -> JSONObject:
        doc: JSONObject = {"id": self.id, "kind": self.kind, "time": self.time, "device": self.device}
        for key, value in (
            ("platform", self.platform),
            ("title_id", self.title_id),
            ("homebrew", self.homebrew),
            ("name", self.name),
        ):
            if value is not None:
                doc[key] = value
        return doc


class ActivityStore(Protocol):
    """What LanternApp keeps of the accounts' activity. Every method must be safe from several threads. Times are
    RFC 3339, in UTC, to the second: they compare as texts."""

    def add(self, item: StoredActivity, since: str) -> bool:
        """Keeps an item as its account's newest; False, and nothing kept, for a download already kept after
        `since` (same_download()). Beyond ACTIVITY_LIMIT items, the account's oldest go."""
        ...

    def activity(self, user: str, since: str) -> Sequence[StoredActivity]:
        """An account's items of after `since`, the newest first."""
        ...

    def purge(self, until: str) -> None:
        """Erases every account's items of `until` or before."""
        ...

    def forget(self, user: str) -> None:
        """Erases an account's items (its own DELETE, or its account deleted)."""
        ...


class MemoryActivity:
    """The accounts' activity held in memory."""

    def __init__(self) -> None:
        self._items: dict[str, list[StoredActivity]] = {}  # by account, the oldest first
        self._seq = 0
        self._lock = threading.RLock()

    def add(self, item: StoredActivity, since: str) -> bool:
        with self._lock:
            mine = self._items.setdefault(item.user, [])
            if any(i.time > since and i.same_download(item) for i in mine):
                return False
            self._seq += 1
            mine.append(dataclasses.replace(item, seq=self._seq))
            del mine[:-ACTIVITY_LIMIT]
            return True

    def activity(self, user: str, since: str) -> list[StoredActivity]:
        with self._lock:
            return [i for i in reversed(self._items.get(user, [])) if i.time > since]

    def purge(self, until: str) -> None:
        with self._lock:
            kept = {u: [i for i in items if i.time > until] for u, items in self._items.items()}
            self._items = {u: items for u, items in kept.items() if items}

    def forget(self, user: str) -> None:
        with self._lock:
            self._items.pop(user, None)


__all__ = [
    "ACTIVITY_DAYS",
    "ACTIVITY_DAYS_LIMIT",
    "ACTIVITY_LIMIT",
    "ActivityStore",
    "MemoryActivity",
    "StoredActivity",
    "new_activity_id",
]
