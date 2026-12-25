"""Games left for a console, on the server's side (SPEC.md § 23): what LanternApp keeps of them.

`PickupStore` is what LanternApp needs; `MemoryPickups` keeps them in memory, `SqlitePickups` in a file. LanternApp does
the protocol's work: which console may be left what and why not, one pickup per game and console, the steps of a state,
the same request sent again, the events of each change (§ 18.2), what a rating cap hides, what time and the devices
gone erase, and an account deleted (§ 5.7).

A server's own pages leave games as a client does, with `LanternApp.leave_pickups()`; `pickup_consoles()`,
`pickups_of()` and `withdraw_pickup()` give them the rest. `LanternApp.pickups_on` is its owner's switch (L-23-1)."""

from __future__ import annotations

import dataclasses
import secrets
import threading
from collections.abc import Collection, Iterable, Sequence
from dataclasses import dataclass
from datetime import timedelta
from typing import Protocol

from lantern._base import JSONObject
from lantern.pickups import OPEN
from lantern.server.accounts import parse_time, utc


def new_pickup_id() -> str:
    return "pk_" + secrets.token_urlsafe(12)


@dataclass(frozen=True)
class PickupLimits:
    """The handshake's limits of pickups (SPEC.md § 23.3): `days` an open one waits after its last change, and a final
    one is kept; how many may be open for a console, and for an account."""

    days: int = 30
    per_console: int = 50
    per_account: int = 200

    def __post_init__(self) -> None:
        if not (1 <= self.days <= 30 and 1 <= self.per_console <= 100 and 1 <= self.per_account <= 1000):
            raise ValueError("days is 1 to 30, per_console 1 to 100, per_account 1 to 1000 (SPEC.md § 23.3)")

    def document(self) -> JSONObject:
        return {
            "pickup_days": self.days,
            "pickups_per_console": self.per_console,
            "pickups_per_account": self.per_account,
        }


@dataclass(frozen=True)
class StoredConsole:
    """What a paired device said it does with a pickup: its id, its platform and `none`, `ask` or `auto`."""

    device: str
    platform: str
    accept: str


@dataclass(frozen=True)
class StoredPickup:
    """A pickup, as kept: the account it is of beside what clients read. `seq`, which the store gives, is its order."""

    id: str
    user: str
    platform: str
    title_id: str
    console: str
    state: str
    created: str
    updated: str
    name: str | None = None
    reason: str | None = None
    by: str | None = None
    seq: int = 0

    @property
    def open(self) -> bool:
        return self.state in OPEN

    def to_json(self, days: int) -> JSONObject:
        """As a client reads it; `expires`, while it is open, is `days` after its last change."""
        doc: JSONObject = {"id": self.id, "platform": self.platform, "title_id": self.title_id}
        if self.name is not None:
            doc["name"] = self.name
        doc.update(console=self.console, state=self.state)
        if self.reason is not None:
            doc["reason"] = self.reason
        if self.by is not None:
            doc["by"] = self.by
        doc.update(created=self.created, updated=self.updated)
        last = parse_time(self.updated)
        if self.open and last is not None:
            doc["expires"] = utc(last + timedelta(days=days))
        return doc


@dataclass(frozen=True)
class PickupRefusal:
    """A game not left for a console, and why: `title`, `console`, `rating_cap`, `waiting` or `full` (§ 23.2)."""

    title_id: str
    console: str
    reason: str

    def to_json(self) -> JSONObject:
        return {"title_id": self.title_id, "console": self.console, "reason": self.reason}


@dataclass(frozen=True)
class SentPickups:
    """What a `client_id` was answered, so that the same request sent again leaves nothing more (L-23.2-4). `content` is
    a digest of what was asked, `device` who asked ("" for the server's own page)."""

    user: str
    device: str
    client_id: str
    content: str
    ids: tuple[str, ...]
    refused: tuple[PickupRefusal, ...]
    at: str


@dataclass(frozen=True)
class LeftPickups:
    """What `LanternApp.leave_pickups()` did: the pickups made, or those a request sent again had made, as they are now;
    what was refused; and whether something is new."""

    items: list[StoredPickup]
    refused: list[PickupRefusal]
    new: bool


class PickupStore(Protocol):
    """What LanternApp keeps of pickups. Every method is called under LanternApp's lock of pickups, and each writes all
    it says or, on an error, nothing."""

    def consoles(self, user: str) -> list[StoredConsole]: ...

    def set_console(self, user: str, console: StoredConsole) -> None:
        """Keeps what a device said, in place of what it had said."""
        ...

    def users(self) -> Collection[str]:
        """The accounts something is kept for."""
        ...

    def pickups(self, user: str) -> list[StoredPickup]:
        """An account's pickups, the oldest first."""
        ...

    def leave(self, pickups: Sequence[StoredPickup], sent: SentPickups | None) -> list[StoredPickup]:
        """Keeps new pickups, and what their request was answered; gives them back with their `seq`."""
        ...

    def sent(self, user: str, device: str, client_id: str) -> SentPickups | None: ...

    def update(self, pickups: Iterable[StoredPickup]) -> None:
        """Keeps the state, the `reason` and the `updated` of pickups it has; one it no longer has stays gone."""
        ...

    def remove(self, user: str, ids: Collection[str]) -> None:
        """Erases pickups of the account; an id of none, or of another's, is skipped."""
        ...

    def drop_console(self, user: str, device: str) -> None:
        """Forgets what a device said. LanternApp removes its pickups itself."""
        ...

    def forget_sent(self, user: str, until: str) -> None:
        """Erases what the requests of an account up to `until` were answered."""
        ...

    def forget(self, user: str) -> None:
        """Erases all that is kept for an account (SPEC.md § 5.7)."""
        ...


class MemoryPickups:
    """Pickups held in memory."""

    def __init__(self) -> None:
        self._consoles: dict[str, dict[str, StoredConsole]] = {}
        self._pickups: dict[str, StoredPickup] = {}
        self._sent: dict[tuple[str, str, str], SentPickups] = {}
        self._seq = 0
        self._lock = threading.RLock()

    def consoles(self, user: str) -> list[StoredConsole]:
        with self._lock:
            return list(self._consoles.get(user, {}).values())

    def set_console(self, user: str, console: StoredConsole) -> None:
        with self._lock:
            self._consoles.setdefault(user, {})[console.device] = console

    def users(self) -> set[str]:
        with self._lock:
            return {*self._consoles, *(p.user for p in self._pickups.values()), *(k[0] for k in self._sent)}

    def pickups(self, user: str) -> list[StoredPickup]:
        with self._lock:
            return sorted((p for p in self._pickups.values() if p.user == user), key=lambda p: p.seq)

    def leave(self, pickups: Sequence[StoredPickup], sent: SentPickups | None) -> list[StoredPickup]:
        with self._lock:
            made = [dataclasses.replace(p, seq=self._seq + n) for n, p in enumerate(pickups, 1)]
            self._seq += len(made)
            self._pickups.update((p.id, p) for p in made)
            if sent is not None:
                self._sent[sent.user, sent.device, sent.client_id] = sent
            return made

    def sent(self, user: str, device: str, client_id: str) -> SentPickups | None:
        with self._lock:
            return self._sent.get((user, device, client_id))

    def update(self, pickups: Iterable[StoredPickup]) -> None:
        with self._lock:
            for p in pickups:
                kept = self._pickups.get(p.id)
                if kept is not None:
                    self._pickups[p.id] = dataclasses.replace(kept, state=p.state, reason=p.reason, updated=p.updated)

    def remove(self, user: str, ids: Collection[str]) -> None:
        with self._lock:
            for i in ids:
                if i in self._pickups and self._pickups[i].user == user:
                    del self._pickups[i]

    def drop_console(self, user: str, device: str) -> None:
        with self._lock:
            mine = self._consoles.get(user, {})
            mine.pop(device, None)
            if not mine:
                self._consoles.pop(user, None)

    def forget_sent(self, user: str, until: str) -> None:
        with self._lock:
            self._sent = {k: s for k, s in self._sent.items() if k[0] != user or s.at > until}

    def forget(self, user: str) -> None:
        with self._lock:
            self._consoles.pop(user, None)
            self._pickups = {i: p for i, p in self._pickups.items() if p.user != user}
            self._sent = {k: s for k, s in self._sent.items() if k[0] != user}


__all__ = [
    "LeftPickups",
    "MemoryPickups",
    "PickupLimits",
    "PickupRefusal",
    "PickupStore",
    "SentPickups",
    "StoredConsole",
    "StoredPickup",
    "new_pickup_id",
]
