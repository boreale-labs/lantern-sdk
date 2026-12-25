"""What a server signs for when it is away (SPEC.md § 27), and what it keeps to take it back: `LanternApp(offline=…)`.

A permit cannot be called back. So the server remembers the list of each one that is still good, and compares it, at
each request of the family, with what its device may read now: whatever took a right away (a device revoked, an account
frozen, a file hidden or removed, a rating cap), what changed is withdrawn, without a hook in each place that changes a
right.

    app = LanternApp(library, …, accounts=…, grant_seed=…, offline=SqliteOffline("offline.db"))

An `OfflineStore` keeps it: `SqliteOffline` in a file, which a real server needs, since a server that forgot what it
signed would never withdraw it (L-27.3-2); `MemoryOffline` for tests and demos.
"""

from __future__ import annotations

import hashlib
import logging
import os
import secrets
import threading
import weakref
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping
from contextlib import AbstractContextManager, contextmanager
from dataclasses import dataclass, field, replace
from typing import Protocol
from urllib.parse import urlsplit

from lantern import ed25519, signatures
from lantern._base import JSONObject
from lantern.grants import is_private
from lantern.offline import (
    FILES_LIMIT,
    LIFETIME,
    LIFETIME_RANGE,
    WITHDRAWN_LIMIT,
    CardPayload,
    OfflineSource,
    PermitPayload,
    Withdrawn,
    files_root,
    make_card,
    make_permit,
    make_withdrawn,
    read_mirrors,
)
from lantern.server._sqlite import SqliteFile, StoreSchemaError
from lantern.server.library import Account

__all__ = [
    "MemoryOffline",
    "MirrorNamer",
    "MirrorQuery",
    "OfflineSchemaError",
    "OfflineSettings",
    "OfflineState",
    "OfflineStore",
    "Permits",
    "Readable",
    "Rights",
    "SqliteOffline",
    "StoredCard",
    "StoredPermit",
    "answer_mirrors",
]

_LOG = logging.getLogger("lantern")
#: The permits followed for one device and one platform: more than one only while a file is away for a moment.
_FOLLOWED = 8
#: The consoles one device may have a card for.
_CARDS = 4


@dataclass
class OfflineSettings:
    """What the server's owner chose, which may change while it runs.

    `on`: whether the family is offered. `lifetime`: how many seconds a permit is good, an hour to 30 days: the longest
    that a right withdrawn can last at a holder cut off from the server, which an owner is told where they set it
    (L-27.7-1). `peers`: whether consoles give files on a permit too (§ 27.5)."""

    on: bool = True
    lifetime: int = LIFETIME
    peers: bool = False

    def __setattr__(self, name: str, value: object) -> None:
        if name == "lifetime" and not (
            isinstance(value, int) and LIFETIME_RANGE[0] <= value <= LIFETIME_RANGE[1] and not isinstance(value, bool)
        ):
            raise ValueError("offline lifetime is 3600 to 2592000 seconds (SPEC.md § 27)")
        super().__setattr__(name, value)


@dataclass(frozen=True)
class StoredPermit:
    """A permit still good, as the server follows it: whose, and the list it stands for (`root`). `exp`: the latest end
    of the permits this one stands for."""

    device: str
    platform: str | None
    key: str
    iat: int
    exp: int
    root: str
    #: What the store calls it; 0 before it is kept.
    id: int = 0


@dataclass(frozen=True)
class StoredCard:
    """The card of a console that shares: its peer's uid, the device it was given to, and when it ends."""

    peer: str
    device: str
    exp: int


class OfflineState(Protocol):
    """What is kept, inside one change of it."""

    def permits(self) -> list[StoredPermit]: ...

    def files(self, root: str) -> list[str]:
        """The list of this root, in ascending order; [] when no permit has it."""
        ...

    def add(self, permit: StoredPermit, files: Collection[str]) -> None:
        """Follows a permit, whose list is `files`, in ascending order."""
        ...

    def drop(self, permit: StoredPermit) -> None:
        """Follows it no more; its list goes with the last permit that has it."""
        ...

    def withdrawn_at(self) -> int:
        """When what was withdrawn last changed, 0 at first."""
        ...

    def withdrawn(self) -> Withdrawn: ...

    def withdraw(self, iat: int, keys: Mapping[str, int], files: Mapping[str, int]) -> None:
        """Adds these entries, or puts them later, and says that the list changed at `iat`."""
        ...

    def forget_withdrawn(self, iat: int, before: int) -> bool:
        """Drops the entries of before that time, and says that the list changed at `iat` if there were any."""
        ...

    def cards(self) -> list[StoredCard]: ...

    def keep_card(self, card: StoredCard) -> None: ...

    def drop_card(self, peer: str) -> None: ...

    def account(self, user: str) -> str:
        """The value of an account in a permit: drawn at random the first time, the same after (L-27.1-4)."""
        ...

    def forget_account(self, user: str) -> None: ...


class OfflineStore(Protocol):
    """Where a server keeps what it signed. One change at a time, for all the processes of the server, whole or not at
    all; and once made, it outlives a power cut."""

    def changing(self) -> AbstractContextManager[OfflineState]: ...


OfflineSchemaError = StoreSchemaError

#: The schema this version writes (SQLite's `user_version`).
SCHEMA = 1

_TABLES = """
CREATE TABLE permits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device TEXT NOT NULL,
    platform TEXT,
    key TEXT NOT NULL,
    iat INTEGER NOT NULL,
    exp INTEGER NOT NULL,
    root TEXT NOT NULL
);
CREATE INDEX permits_by_root ON permits(root);
CREATE TABLE lists (
    root TEXT NOT NULL PRIMARY KEY,
    files BLOB NOT NULL
);
CREATE TABLE withdrawn (
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    at INTEGER NOT NULL,
    PRIMARY KEY (kind, name)
);
CREATE TABLE changed (
    one INTEGER PRIMARY KEY CHECK (one = 1),
    at INTEGER NOT NULL
);
CREATE TABLE cards (
    peer TEXT NOT NULL PRIMARY KEY,
    device TEXT NOT NULL,
    exp INTEGER NOT NULL
);
CREATE TABLE accounts (
    user TEXT NOT NULL PRIMARY KEY,
    value TEXT NOT NULL
)
"""


class SqliteOffline:
    """What a server signed for when it is away, in a SQLite file; safe from several threads, and from several processes
    of one server."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self._file = SqliteFile(path, what="offline", schema=SCHEMA, tables=_TABLES, sentinel="permits")
        # A permit that a power cut made the server forget would never be withdrawn: here each change is synced
        self._file.db.execute("PRAGMA synchronous = FULL")

    def close(self) -> None:
        self._file.close()

    def __enter__(self) -> SqliteOffline:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    @contextmanager
    def changing(self) -> Iterator[OfflineState]:
        with self._file.transaction():
            yield self

    def permits(self) -> list[StoredPermit]:
        rows = self._file.db.execute(
            "SELECT device, platform, key, iat, exp, root, id FROM permits ORDER BY id"
        ).fetchall()
        return [StoredPermit(*row) for row in rows]

    def files(self, root: str) -> list[str]:
        row = self._file.db.execute("SELECT files FROM lists WHERE root = ?", (root,)).fetchone()
        raw: bytes = row[0] if row is not None else b""
        return [raw[i : i + 32].hex() for i in range(0, len(raw), 32)]

    def add(self, permit: StoredPermit, files: Collection[str]) -> None:
        self._file.db.execute(
            "INSERT OR IGNORE INTO lists (root, files) VALUES (?, ?)", (permit.root, bytes.fromhex("".join(files)))
        )
        self._file.db.execute(
            "INSERT INTO permits (device, platform, key, iat, exp, root) VALUES (?, ?, ?, ?, ?, ?)",
            (permit.device, permit.platform, permit.key, permit.iat, permit.exp, permit.root),
        )

    def drop(self, permit: StoredPermit) -> None:
        self._file.db.execute("DELETE FROM permits WHERE id = ?", (permit.id,))
        self._file.db.execute(
            "DELETE FROM lists WHERE root = ? AND NOT EXISTS (SELECT 1 FROM permits WHERE root = ?)",
            (permit.root, permit.root),
        )

    def withdrawn_at(self) -> int:
        row = self._file.db.execute("SELECT at FROM changed").fetchone()
        return int(row[0]) if row is not None else 0

    def withdrawn(self) -> Withdrawn:
        found: dict[str, dict[str, int]] = {"key": {}, "file": {}}
        for kind, name, at in self._file.db.execute("SELECT kind, name, at FROM withdrawn"):
            found[kind][name] = at
        return Withdrawn(self.withdrawn_at(), found["key"], found["file"])

    def _changed(self, iat: int) -> None:
        self._file.db.execute("INSERT OR REPLACE INTO changed (one, at) VALUES (1, ?)", (iat,))

    def withdraw(self, iat: int, keys: Mapping[str, int], files: Mapping[str, int]) -> None:
        self._file.db.executemany(
            "INSERT INTO withdrawn (kind, name, at) VALUES (?, ?, ?) "
            "ON CONFLICT(kind, name) DO UPDATE SET at = max(at, excluded.at)",
            [("key", k, at) for k, at in keys.items()] + [("file", f, at) for f, at in files.items()],
        )
        self._changed(iat)

    def forget_withdrawn(self, iat: int, before: int) -> bool:
        gone = self._file.db.execute("DELETE FROM withdrawn WHERE at < ?", (before,)).rowcount
        if gone:
            self._changed(iat)
        return gone > 0

    def cards(self) -> list[StoredCard]:
        rows = self._file.db.execute("SELECT peer, device, exp FROM cards ORDER BY peer").fetchall()
        return [StoredCard(*row) for row in rows]

    def keep_card(self, card: StoredCard) -> None:
        self._file.db.execute(
            "INSERT OR REPLACE INTO cards (peer, device, exp) VALUES (?, ?, ?)", (card.peer, card.device, card.exp)
        )

    def drop_card(self, peer: str) -> None:
        self._file.db.execute("DELETE FROM cards WHERE peer = ?", (peer,))

    def account(self, user: str) -> str:
        self._file.db.execute(
            "INSERT OR IGNORE INTO accounts (user, value) VALUES (?, ?)", (user, "a_" + secrets.token_urlsafe(16))
        )
        return str(self._file.db.execute("SELECT value FROM accounts WHERE user = ?", (user,)).fetchone()[0])

    def forget_account(self, user: str) -> None:
        self._file.db.execute("DELETE FROM accounts WHERE user = ?", (user,))


class MemoryOffline(SqliteOffline):
    """The same, held in memory, for tests and demos: a server that restarts with it forgets the permits it signed, and
    never withdraws them."""

    def __init__(self) -> None:
        super().__init__(":memory:")
        weakref.finalize(self, self._file.close)


# What a device may read.


@dataclass(frozen=True)
class Readable:
    """The files a device may read now: `every` one, and `files`, those its permit lists, 100,000 at most, in ascending
    order, whose tree has the `root`."""

    every: frozenset[str]
    files: tuple[str, ...] = field(repr=False)
    root: str

    @classmethod
    def of(cls, every: Iterable[str]) -> Readable:
        found = frozenset(every)
        files = tuple(sorted(found)[:FILES_LIMIT])
        return cls(found, files, _root_of(files))


_roots: dict[bytes, str] = {}
_roots_lock = threading.Lock()


def _root_of(files: tuple[str, ...]) -> str:
    """files_root(), remembered: the tree of a large library is long to make, and changes only with it."""
    name = hashlib.sha256("".join(files).encode()).digest()
    with _roots_lock:
        found = _roots.get(name)
    if found is None:
        found = files_root(files)
        with _roots_lock:
            while len(_roots) >= 64:
                _roots.pop(next(iter(_roots)))
            _roots[name] = found
    return found


class Rights(Protocol):
    """Who may read what, at this moment."""

    @property
    def held(self) -> Collection[str]:
        """Every file the server serves to someone."""
        ...

    @property
    def away(self) -> Collection[str]:
        """The files that are away for a moment, on a disk that was unplugged, which need not be withdrawn."""
        ...

    def of(self, device: str, key: str, platform: str | None) -> Readable | None:
        """What this device may read, for this platform (None: all); None when it is no longer one of the server's, with
        this key and the right to read the library."""
        ...


class Permits:
    """What `LanternApp` signs in advance (SPEC.md § 27.1 to § 27.3, § 27.5), over an OfflineStore. `rights` is read
    inside the change of the store: read before, it would not know a device paired meanwhile, whose permit it would then
    withdraw."""

    def __init__(self, store: OfflineStore, settings: OfflineSettings, *, uid: str, seed: bytes) -> None:
        self.store, self.settings, self.uid = store, settings, uid
        self._seed = seed
        self._signed: tuple[int, JSONObject] | None = None
        #: The lists, by their roots, of which nothing is missing in another.
        self._whole: dict[tuple[str, str], None] = {}

    # What is taken back (L-27.3-1).

    def _sweep(self, state: OfflineState, rights: Rights, now: int) -> None:
        """Withdraws what is no longer allowed, before any answer of the family."""
        keys: dict[str, int] = {}
        files: dict[str, int] = {}
        permits, held, away = state.permits(), rights.held, rights.away
        before: Withdrawn | None = None
        missed: dict[tuple[str, int], list[str]] = {}
        for permit in permits:
            if permit.exp < now:
                state.drop(permit)
                continue
            allowed, at = rights.of(permit.device, permit.key, permit.platform), max(now, permit.iat)
            if allowed is None:
                keys[permit.key] = max(at, keys.get(permit.key, 0))
                continue
            if allowed.root == permit.root:
                continue
            pair = permit.root, allowed.root
            if pair in self._whole and len(allowed.every) == len(allowed.files):
                continue  # each list is compared once with what is read now, not at each request
            missing = missed.get((permit.root, id(allowed)))
            if missing is None:
                listed = state.files(permit.root)
                missing = missed[permit.root, id(allowed)] = [f for f in listed if f not in allowed.every]
            if not missing and len(allowed.every) == len(allowed.files):
                self._whole[pair] = None
                while len(self._whole) > 1024:
                    self._whole.pop(next(iter(self._whole)))
            gone = {f for f in missing if f not in away}
            if not gone:
                continue
            before = before or state.withdrawn()
            if any(f in held for f in gone) or len(before.files.keys() | files.keys() | gone) > WITHDRAWN_LIMIT:
                keys[permit.key] = max(at, keys.get(permit.key, 0))
                continue
            files.update({f: max(at, files.get(f, 0)) for f in gone})
            rest = [f for f in state.files(permit.root) if f not in gone]
            state.drop(permit)
            if rest:
                state.add(replace(permit, root=_root_of(tuple(rest))), rest)
        if keys or files:
            self._withdraw(state, now, keys, files)
        # An entry stays until the permits that it ends have all expired (L-27.3-2)
        state.forget_withdrawn(max(state.withdrawn_at() + 1, now), now - LIFETIME_RANGE[1])
        for card in state.cards():
            if card.exp < now:
                state.drop_card(card.peer)

    @staticmethod
    def _withdraw(state: OfflineState, now: int, keys: Mapping[str, int], files: Mapping[str, int]) -> None:
        state.withdraw(max(state.withdrawn_at() + 1, now), keys, files)  # `iat` grows (L-27.3-4)
        for permit in state.permits():
            if keys.get(permit.key, -1) >= permit.iat:  # ended: nothing more to follow
                state.drop(permit)

    # What is given.

    def permit(
        self, rights: Callable[[], Rights], *, device: str, user: str, public: bytes, platform: str | None, now: int
    ) -> tuple[str, PermitPayload] | None:
        """A permit for this device, and what it states; None when the server could not take it back, its lists of what
        was withdrawn being full."""
        key = signatures.keyid(public)
        with self.store.changing() as state:
            now_rights = rights()
            self._sweep(state, now_rights, now)
            allowed = now_rights.of(device, key, platform) or Readable.of(())
            exp, listed = now, frozenset(allowed.files)
            followed = [p for p in state.permits() if (p.device, p.platform) == (device, platform)]
            for old in list(followed):
                # The new one stands for those whose list it holds; it is followed until the last of them ends
                if old.root == allowed.root or listed.issuperset(state.files(old.root)):
                    exp = max(exp, old.exp)
                    state.drop(old)
                    followed.remove(old)
            if len(followed) >= _FOLLOWED:
                self._withdraw(state, now, {key: min(p.iat for p in followed)}, {})
            withdrawn = state.withdrawn()
            if len({*withdrawn.keys, *(p.key for p in state.permits()), key}) > WITHDRAWN_LIMIT:
                return None
            # Later than what ended others, of this device or of these files (L-27.3-3)
            ended = [withdrawn.keys.get(key, -1), *(withdrawn.files.get(f, -1) for f in allowed.files)]
            iat = max(now, max(ended) + 1)
            payload = PermitPayload(
                account=state.account(user),
                count=len(allowed.files),
                exp=iat + self.settings.lifetime,
                iat=iat,
                key=public,
                root=allowed.root,
                uid=self.uid,
            )
            if allowed.files:  # one that lists nothing opens nothing
                followed_until = max(exp, payload.exp)
                state.add(StoredPermit(device, platform, key, iat, followed_until, allowed.root), allowed.files)
        return make_permit(self._seed, payload), payload

    def listed(
        self, rights: Callable[[], Rights], root: str, *, device: str, public: bytes, platform: str | None, now: int
    ) -> tuple[str, ...] | None:
        """The list of `root`, when a permit made now for this device has it, for this platform or for one that it asked
        a permit for (L-27.2-1); None otherwise."""
        key = signatures.keyid(public)
        with self.store.changing() as state:
            now_rights = rights()
            self._sweep(state, now_rights, now)
            platforms = [platform, *(p.platform for p in state.permits() if p.device == device)]
        for wanted in dict.fromkeys(platforms):
            allowed = now_rights.of(device, key, wanted)
            if allowed is not None and allowed.root == root:
                return allowed.files
        return None

    def withdrawn(self, rights: Callable[[], Rights], *, now: int) -> JSONObject:
        """What was withdrawn, signed (§ 27.3)."""
        with self.store.changing() as state:
            self._sweep(state, rights(), now)
            at = state.withdrawn_at()
            if self._signed is not None and self._signed[0] == at:
                return self._signed[1]
            found = state.withdrawn()
        doc = make_withdrawn(self._seed, self.uid, found)
        self._signed = at, doc
        return doc

    def card(self, *, device: str, peer: str, spki: str, now: int) -> tuple[str, CardPayload] | None:
        """A card for the console `device`, whose peer is `peer`, with the certificate `spki`; None when one that is
        still good names that peer for another device (L-27.5-2), or when this one has a few already."""
        exp = now + self.settings.lifetime
        with self.store.changing() as state:
            good = {c.peer: c for c in state.cards() if c.exp >= now}
            before = good.get(peer)
            if before is not None and before.device != device:
                return None
            if before is None and sum(c.device == device for c in good.values()) >= _CARDS:
                return None
            state.keep_card(StoredCard(peer, device, max(exp, before.exp if before is not None else 0)))
        payload = CardPayload(exp=exp, iat=now, peer=peer, spki=spki, uid=self.uid)
        return make_card(self._seed, payload), payload

    def drop_cards(self, device: str) -> None:
        """The console shares no more (L-27.5-3)."""
        with self.store.changing() as state:
            for card in state.cards():
                if card.device == device:
                    state.drop_card(card.peer)

    def forget(self, user: str) -> None:
        """An account was deleted: another of the same name gets another value. Its permits are withdrawn at the next
        request of the family, with its devices."""
        with self.store.changing() as state:
            state.forget_account(user)

    @property
    def public(self) -> bytes:
        return ed25519.public_key(self._seed)


# The mirrors that take permits (SPEC.md § 27.1).


@dataclass(frozen=True, slots=True)
class MirrorQuery:
    """Who asks for a permit: `address` is the caller's network address, as the server sees it."""

    platform: str | None
    address: str
    account: Account


MirrorNamer = Callable[[MirrorQuery], Iterable[OfflineSource]]


def answer_mirrors(namer: MirrorNamer, query: MirrorQuery) -> list[JSONObject]:
    """The `mirrors` of a permit's answer: those `namer` gives that a client may ask (HTTPS, L-27.1-5, an `spki` that is
    one), a private address for a caller of a private network alone (L-19.7-4), 8 at most. A `namer` that raises is
    logged, and the permit goes without any."""
    try:
        named = list(namer(query))
    except Exception:  # noqa: BLE001 - the owner's code: a hint that fails never costs the permit
        _LOG.exception("the mirrors that take permits could not be named")
        return []
    near = is_private(query.address)
    out: list[JSONObject] = []
    for mirror in named:
        doc: JSONObject = {"url": mirror.url, **({"spki": mirror.spki} if mirror.spki is not None else {})}
        found = read_mirrors([doc])
        if not found:
            _LOG.warning("a mirror whose address or spki is not one is not named: %s", mirror.url)
        elif near or not is_private(urlsplit(found[0].url).hostname or ""):
            out.append(doc)
    return out[:8]
