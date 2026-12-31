"""The apps' own backups, on the server's side (SPEC.md § 9.5): what LanternApp keeps of what a homebrew holds of its
user, encrypted on the device under a key this server never has.

`AppBackupStore` is what LanternApp needs; `MemoryAppBackups` keeps them in memory, `FileAppBackups` in a folder.
LanternApp does the protocol's work: the scheme and the key id a backup must begin with, Content-Digest, the limits
(`AppBackupLimits`), the same bytes sent again, the oldest dropped, and erasing an account's when it is deleted. A
store keeps bytes and documents, and has nothing to open them with.
"""

from __future__ import annotations

import dataclasses
import json
import re
import secrets
import threading
from collections.abc import Callable, Collection, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from lantern._base import SCHEMA, DocumentError, JSONObject, JSONValue
from lantern._files import replace_file
from lantern._generated.models import AppBackup
from lantern.server.files import FileRef
from lantern.server.http import ProblemError

#: What a server's owner may say of the family: at 0, open, or closed to new backups.
APP_BACKUPS_MODES = ("off", "open", "closed")
#: How a server may ask what a backup holds (`limits.app_backup_parts`); None takes none of it.
APP_BACKUP_PARTS = ("optional", "proposed", "required")
#: The ids this toolkit gives (safe as file names).
BACKUP_ID = re.compile(r"^b_[A-Za-z0-9_-]{1,64}\Z")


def new_backup_id() -> str:
    return "b_" + secrets.token_urlsafe(9)


@dataclass(frozen=True)
class AppBackupLimits:
    """`limits.app_backup_size` (`size`, the largest backup, 1 to 64 MiB) and `limits.app_backups_kept` (`kept`, how
    many per homebrew, platform and device); `total`, the bytes one account keeps in all (413 beyond, and nothing
    is dropped to make room)."""

    size: int = 8 << 20
    kept: int = 10
    total: int = 256 << 20

    def __post_init__(self) -> None:
        if not (1 << 20 <= self.size <= 64 << 20 and self.kept >= 1 and self.total >= self.size):
            raise ValueError("app backup limits: size 1 to 64 MiB, kept 1 or more, total size or more (SPEC.md § 9.5)")


@dataclass(frozen=True)
class StoredAppBackup:
    """A backup, as kept: its document, and `seq`, its order, which the store gives and never gives again."""

    seq: int
    entry: AppBackup


class AppBackupStore(Protocol):
    """What LanternApp keeps of the apps' own backups. Every method is called under LanternApp's lock of them."""

    def backups(self, user: str) -> Sequence[StoredAppBackup]:
        """The account's backups, of every homebrew, the oldest kept first."""
        ...

    def archive(self, user: str, backup_id: str) -> FileRef | None:
        """A backup's bytes, as sent; None when the account has none of that id."""
        ...

    def keep(self, user: str, entry: AppBackup, data: bytes) -> None:
        """Keeps a new backup."""
        ...

    def drop(self, user: str, backup_ids: Collection[str]) -> None:
        """Erases backups of the account, their bytes with them; an id it has not is nothing."""
        ...

    def forget(self, user: str) -> None:
        """Erases every backup of an account (SPEC.md § 5.7)."""
        ...

    def forget_parts(self) -> None:
        """Erases the parts and versions kept of every backup, of every account; the backups stay
        (SPEC.md § 9.5)."""
        ...


def _public(entry: AppBackup) -> AppBackup:
    """A backup as clients see it: without what another writer kept beside it."""
    return dataclasses.replace(entry, schema=None, extra={})


class MemoryAppBackups:
    """The apps' own backups, held in memory."""

    def __init__(self) -> None:
        self._kept: dict[str, list[tuple[StoredAppBackup, bytes]]] = {}
        self._seq = 0
        self._lock = threading.RLock()

    def backups(self, user: str) -> Sequence[StoredAppBackup]:
        with self._lock:
            return [b for b, _ in self._kept.get(user, [])]

    def archive(self, user: str, backup_id: str) -> FileRef | None:
        with self._lock:
            found = next((d for b, d in self._kept.get(user, []) if b.entry.backup_id == backup_id), None)
        return None if found is None else FileRef.of_bytes(found)

    def keep(self, user: str, entry: AppBackup, data: bytes) -> None:
        with self._lock:
            self._seq += 1
            self._kept.setdefault(user, []).append((StoredAppBackup(self._seq, _public(entry)), bytes(data)))

    def drop(self, user: str, backup_ids: Collection[str]) -> None:
        with self._lock:
            self._kept[user] = [(b, d) for b, d in self._kept.get(user, []) if b.entry.backup_id not in backup_ids]

    def forget(self, user: str) -> None:
        with self._lock:
            self._kept.pop(user, None)

    def forget_parts(self) -> None:
        with self._lock:
            for kept in self._kept.values():
                kept[:] = [
                    (StoredAppBackup(b.seq, dataclasses.replace(b.entry, parts=None, app_version=None)), d)
                    for b, d in kept
                ]


class FileAppBackups:
    """The apps' own backups in a folder, for one process: `index.json` (their documents, with its `schema`) and
    `data/<backup id>`, the bytes as sent.

    The index follows the rule of versioned formats: one of a newer `schema` than this toolkit's reads as no backup
    at all and is never written over (every write then answers 503); one this toolkit rewrites keeps the keys it
    does not know, its own and each entry's."""

    def __init__(self, folder: str | Path) -> None:
        self.folder = Path(folder)
        self.path = self.folder / "index.json"
        self._lock = threading.RLock()
        self.index: JSONObject = {"schema": SCHEMA, "count": 0, "backups": []}
        #: False when the index is of a newer schema: nothing is listed, nothing written.
        self.writable = True
        self._load()

    def _load(self) -> None:
        try:
            raw = self.path.read_bytes()
        except FileNotFoundError:
            return
        try:
            doc = json.loads(raw)
        except ValueError as e:
            raise DocumentError(f"not JSON ({e})", str(self.path)) from None
        version = doc.get("schema") if isinstance(doc, dict) else None
        if not isinstance(doc, dict) or not isinstance(version, int) or isinstance(version, bool):
            raise DocumentError("an object with an integer schema", str(self.path))
        if version > SCHEMA:  # a newer writer's: read as absent, never written over
            self.writable = False
            return
        if not isinstance(doc.get("backups"), list):
            doc["backups"] = []
        self.index = doc

    def _write(self) -> None:
        replace_file(self.path, json.dumps(self.index, ensure_ascii=False, separators=(",", ":")).encode())

    def _check_writable(self) -> None:
        if not self.writable:
            raise ProblemError(
                503,
                "unavailable",
                "The index of the apps' backups is of a newer schema than this server: it keeps none now.",
                headers={"Retry-After": "3600"},
            )

    def _entries(self) -> list[JSONValue]:
        entries = self.index["backups"]
        assert isinstance(entries, list)
        return entries

    def _data(self, backup_id: str) -> Path:
        return self.folder / "data" / backup_id

    def _mine(self, user: str) -> Iterator[tuple[JSONObject, StoredAppBackup]]:
        for raw in self._entries():
            if not isinstance(raw, dict) or raw.get("user") != user:
                continue
            seq = raw.get("seq")
            try:
                entry = AppBackup.from_json({k: v for k, v in raw.items() if k not in ("user", "seq")}, "index.json")
            except DocumentError:
                continue
            if isinstance(seq, int) and BACKUP_ID.match(entry.backup_id):
                yield raw, StoredAppBackup(seq, _public(entry))

    def backups(self, user: str) -> Sequence[StoredAppBackup]:
        with self._lock:
            return [b for _, b in self._mine(user)]

    def archive(self, user: str, backup_id: str) -> FileRef | None:
        with self._lock:
            found = next((b.entry for _, b in self._mine(user) if b.entry.backup_id == backup_id), None)
        if found is None or not self._data(backup_id).is_file():
            return None
        return FileRef(str(self._data(backup_id)), found.size, found.sha256)

    def keep(self, user: str, entry: AppBackup, data: bytes) -> None:
        with self._lock:
            self._check_writable()
            replace_file(self._data(entry.backup_id), data)
            last = self.index.get("count")
            seq = (last if isinstance(last, int) else 0) + 1
            self.index["count"] = seq
            self._entries().append({"user": user, "seq": seq, **_public(entry).to_json()})
            self._write()

    def drop(self, user: str, backup_ids: Collection[str]) -> None:
        self._erase(user, lambda backup_id: backup_id in backup_ids)

    def forget(self, user: str) -> None:
        self._erase(user, lambda backup_id: True)

    def forget_parts(self) -> None:
        with self._lock:
            if not self.writable:  # a newer writer's index is never written over
                return
            told = [e for e in self._entries() if isinstance(e, dict) and ("parts" in e or "app_version" in e)]
            for e in told:
                e.pop("parts", None)
                e.pop("app_version", None)
            if told:
                self._write()

    def _erase(self, user: str, chosen: Callable[[str], bool]) -> None:
        with self._lock:
            self._check_writable()
            gone = [(raw, b.entry.backup_id) for raw, b in self._mine(user) if chosen(b.entry.backup_id)]
            if not gone:
                return
            for _, backup_id in gone:  # the bytes first: a crash here leaves an entry to erase again, never bytes
                self._data(backup_id).unlink(missing_ok=True)
            self.index["backups"] = [e for e in self._entries() if not any(e is raw for raw, _ in gone)]
            self._write()


__all__ = [
    "APP_BACKUPS_MODES",
    "APP_BACKUP_PARTS",
    "AppBackupLimits",
    "AppBackupStore",
    "FileAppBackups",
    "MemoryAppBackups",
    "StoredAppBackup",
    "new_backup_id",
]
