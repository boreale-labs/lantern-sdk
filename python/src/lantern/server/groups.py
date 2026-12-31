"""One account's devices together (SPEC.md § 28), on the server's side: what LanternApp keeps of them.

`GroupStore` is what LanternApp needs; `MemoryGroups` keeps in memory, `SqliteGroups` in a file. A store holds, for
each account, homebrew, device and name, the last sealed document taken, as sent, and reads none: it has no key.
LanternApp does the protocol's work: who may take part, the turns, the limits and what is erased."""

from __future__ import annotations

import dataclasses
import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol

#: The most homebrews whose groups one device takes part in (L-28-10).
HOMEBREWS_LIMIT = 8


@dataclass(frozen=True, slots=True)
class StoredGroupDocument:
    """A sealed document as it was sent (`sealed`, its base64), and `change`, the store's count when it was kept:
    what an answer's `since` is compared with."""

    user: str
    homebrew: str
    device: str
    name: str
    seq: int
    sealed: str
    change: int = 0


class GroupStore(Protocol):
    """What the server keeps of its accounts' groups. LanternApp calls it under one lock of its own."""

    def documents(self, user: str) -> list[StoredGroupDocument]:
        """What an account's devices keep, every homebrew."""
        ...

    def keep(self, documents: Sequence[StoredGroupDocument]) -> None:
        """Keeps each in place of the one of its account, homebrew, device and name, with the next `change`, set
        here."""
        ...

    def change(self) -> int:
        """The `change` of the last document kept, never one given before."""
        ...

    def saw(self, device: str, at: str) -> None:
        """Notes when a device last passed, to the minute."""
        ...

    def seen(self, device: str) -> str | None: ...

    def users(self) -> set[str]:
        """The accounts whose devices keep something."""
        ...

    def erase(self, user: str, homebrew: str | None = None, device: str | None = None) -> None:
        """Erases an account's documents, of one homebrew or all, of one device or all."""
        ...

    def clear(self) -> None:
        """Erases everything: its owner turned the family off (L-28-12)."""
        ...


class MemoryGroups:
    """Groups held in memory: gone with the process, which L-28-40 has its devices send again."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._documents: dict[tuple[str, str, str, str], StoredGroupDocument] = {}
        self._seen: dict[str, str] = {}
        # From the clock: a `since` from before a restart stays behind what is kept after it.
        self._change = time.time_ns() // 1_000_000

    def documents(self, user: str) -> list[StoredGroupDocument]:
        with self._lock:
            return [d for d in self._documents.values() if d.user == user]

    def keep(self, documents: Sequence[StoredGroupDocument]) -> None:
        with self._lock:
            for d in documents:
                self._change += 1
                self._documents[(d.user, d.homebrew, d.device, d.name)] = dataclasses.replace(d, change=self._change)

    def change(self) -> int:
        with self._lock:
            return self._change

    def saw(self, device: str, at: str) -> None:
        with self._lock:
            self._seen[device] = at

    def seen(self, device: str) -> str | None:
        with self._lock:
            return self._seen.get(device)

    def users(self) -> set[str]:
        with self._lock:
            return {d.user for d in self._documents.values()}

    def erase(self, user: str, homebrew: str | None = None, device: str | None = None) -> None:
        with self._lock:
            gone = [
                k
                for k, d in self._documents.items()
                if d.user == user and homebrew in (None, d.homebrew) and device in (None, d.device)
            ]
            for k in gone:
                del self._documents[k]
            still = {d.device for d in self._documents.values()}
            self._seen = {k: v for k, v in self._seen.items() if k in still}

    def clear(self) -> None:
        with self._lock:
            self._documents.clear()
            self._seen.clear()
