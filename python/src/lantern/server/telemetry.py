"""What a server keeps of its accounts' telemetry (SPEC.md § 5.10), and the rules it keeps it by.

`TelemetryStore` is what holds it; `MemoryTelemetry` keeps it in memory, `SqliteTelemetry` (lantern.server.
sqlite_telemetry) in a file. `TelemetrySettings` is what the server's owner decides: the sections it wants, the uses it
makes of them, none by default, and how long. `TelemetryRecords` does the protocol's work on a store: what is in
effect, what was stopped, the history, and what goes by itself; LanternApp makes one, `app.telemetry`, whose methods a
server's own pages read telemetry with.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from datetime import UTC, date, datetime, timedelta
from typing import Protocol

from lantern._base import JSONObject, JSONValue
from lantern.server.http import ProblemError, gone, unauthorized
from lantern.server.rankings import PERIOD_WEEKS, Download, Game, Rankings, Shared, count, period_of
from lantern.telemetry import MAIN_USES, RANKED_SECTIONS, RANKINGS, SECTIONS, USES, needed, week_of, week_start

#: The largest `limits.telemetry_size`.
TELEMETRY_MOST = 4 << 20
#: The parts of a document whose changes a history holds, and `play`, which it holds by week.
_PARTS = ("app", "system", "apps", "homebrew")
#: About two thousand years: a longer history is as good as one without a limit, and a date holds it.
_DAYS_MOST = 730_000


#: What a device has to send its first entry, once paired, before it may be held (L-5.10-77).
GRACE = timedelta(days=1)


def chosen(
    required: Collection[str], proposed: Collection[str], sections: Collection[str], uses: Collection[str]
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """(`required`, `proposed`) as `asks` gives them, in the text's order; ValueError when the owner's choices do not
    stand: one that the server does not offer, one in both, or a `required` without one of MAIN_USES (L-5.10-68)."""
    offered = [c for c in SECTIONS + USES if c in sections or c in uses]
    if not set(required) | set(proposed) <= set(offered):
        raise ValueError("telemetry required and proposed are among the sections and uses that the server offers")
    if set(required) & set(proposed):
        raise ValueError("a telemetry choice is required or proposed, not both")
    if required and not set(required) & set(MAIN_USES):
        raise ValueError("telemetry required holds view, statistics, messages or rankings: a document needs one")
    return tuple(c for c in offered if c in required), tuple(c for c in offered if c in proposed)


def lacking(required: Collection[str], agreed: object) -> tuple[str, ...]:
    """The required uses that a pairing request's `agreed` lacks (L-5.10-73); a section never is (L-5.10-74)."""
    said = agreed if isinstance(agreed, list | tuple) else ()
    return tuple(u for u in USES if u in required and u not in said)


def meets(required: Collection[str], entries: Sequence[StoredTelemetry]) -> bool:
    """Whether a device meets what its server requires, by the entries that it sent last, as kept: one at least, each
    with every required use in effect and no required section refused or stopped (L-5.10-75)."""
    uses = {c for c in required if c in USES}
    sections = {c for c in required if c in SECTIONS}
    return bool(entries) and all(
        uses <= set(e.uses) and not sections & (set(e.refused) | set(e.stopped)) for e in entries
    )


def held(
    required: Collection[str],
    entries: Sequence[StoredTelemetry],
    paired: datetime,
    now: datetime,
    *,
    held_from: datetime | None = None,
    account: bool = True,
) -> bool:
    """Whether a server may hold a device (L-5.10-77, L-5.10-82, L-5.10-83): never one that meets what is required,
    one whose token has not the scope `account`, which can send no entry, one paired by `held_from` before that time,
    nor one without an entry within a day of its pairing."""
    if not required or not account or meets(required, entries):
        return False
    if held_from is not None and paired <= held_from and now < held_from:
        return False
    return bool(entries) or now - paired >= GRACE


@dataclass(frozen=True)
class TelemetrySettings:
    """What the server's owner decides (L-5.10-3): `sections`, those the server wants; `uses`, what it does with them,
    each of which it must name and none that it does not make (L-5.10-2): without one, telemetry is off. `size` is
    `limits.telemetry_size` (64 KiB to 4 MiB), `days` `limits.telemetry_days` (30 to 366), `history_days`
    `limits.telemetry_history_days` (1 or more, None to keep a history without a limit), and `entries` how many an
    account may have (413 beyond, and none is dropped).

    With the use `rankings`: `rankings_accounts`, `limits.rankings_accounts`, is how many accounts a game needs to be in
    a list, from 1, which suits people who know each other (5 is a fair default, and 10 where they do not); who agreed
    to a higher number is not counted until they agree again (L-5.10-49). `rankings` are the lists given, of
    lantern.telemetry.RANKINGS, and `unranked` the games, (platform, title_id), that none shows.

    What the server asks for (L-5.10-65 to L-5.10-83): `required`, the sections and uses without which no device
    uses the server, and `proposed`, those a client may show as already chosen, saying that the server proposes them.
    Both are empty by default, and stay so until the owner sets them (L-5.10-67): every choice is then optional, as
    before. Each names sections and uses that the server offers, none is in both, and `required` holds one of view,
    statistics, messages and rankings at least (L-5.10-68). `held_from`, a time in UTC: the devices paired by then
    are held to what is required only from then; give it where a choice becomes required on a server that already
    has devices (L-5.10-78). An app that does not know `asks` cannot pair with a server that requires something:
    its owner chose so. In European law a box ticked in advance is no consent, nor is one that access depends on:
    these are the owner's to decide, and to answer for."""

    sections: Sequence[str] = SECTIONS
    uses: Sequence[str] = ()
    size: int = 1 << 20
    days: int = 180
    history_days: int | None = 365
    entries: int = 64
    rankings_accounts: int = 5
    rankings: Sequence[str] = RANKINGS
    unranked: Collection[Game] = ()
    required: Sequence[str] = ()
    proposed: Sequence[str] = ()
    held_from: datetime | None = None

    def __post_init__(self) -> None:
        if isinstance(self.required, str) or isinstance(self.proposed, str):
            raise ValueError("telemetry required and proposed are lists of sections and uses")
        for name, every in (("sections", SECTIONS), ("uses", USES), ("rankings", RANKINGS)):
            some = getattr(self, name)
            if isinstance(some, str) or not set(some) <= set(every):
                raise ValueError(f"telemetry {name} are of {', '.join(every)}")
            object.__setattr__(self, name, tuple(x for x in every if x in some))
        if self.uses and not set(self.uses) & set(MAIN_USES):
            raise ValueError("telemetry uses hold view, statistics, messages or rankings: the others only add to them")
        if "rankings" in self.uses and not set(self.sections) & set(RANKED_SECTIONS):
            raise ValueError("telemetry sections hold play or apps for the use rankings, which reads no other")
        object.__setattr__(self, "unranked", frozenset(self.unranked))
        required, proposed = chosen(self.required, self.proposed, self.sections, self.uses)
        object.__setattr__(self, "required", required)
        object.__setattr__(self, "proposed", proposed)
        if self.held_from is not None and self.held_from.tzinfo is None:
            raise ValueError("telemetry held_from is a time with its zone (UTC)")
        if not (
            1 << 16 <= self.size <= TELEMETRY_MOST
            and 30 <= self.days <= 366
            and (self.history_days is None or self.history_days >= 1)
            and self.entries >= 1
            and self.rankings_accounts >= 1
        ):
            raise ValueError(
                "telemetry limits: size 64 KiB to 4 MiB, days 30 to 366, history_days 1 or more, or None, entries "
                "and rankings_accounts 1 or more (SPEC.md § 5.10)"
            )


@dataclass(frozen=True)
class StoredTelemetry:
    """An entry, as kept, without its document: `seq`, the order it was received in, which the store gives; `uses` those
    in effect, `sections` those kept, `size` the document's, in bytes; `since`, the first day of its history, None
    when it has none; `history_days`, what its user agreed to (None without a limit); `history_size`, in bytes;
    `rankings_accounts`, the number of accounts its user was told, None without the use `rankings`."""

    user: str
    console: str
    homebrew: str
    platform: str
    consent: str
    received: str
    device: str
    device_id: str
    uses: tuple[str, ...] = ()
    sections: tuple[str, ...] = ()
    refused: tuple[str, ...] = ()
    stopped: tuple[str, ...] = ()
    size: int = 0
    since: str | None = None
    history_days: int | None = None
    history_size: int = 0
    seq: int = 0
    rankings_accounts: int | None = None

    @property
    def key(self) -> tuple[str, str, str]:
        return self.user, self.console, self.homebrew


@dataclass(frozen=True)
class TelemetryHistory:
    """What changed on a console, by the day the server learned of it (L-5.10-38), oldest first: `changes`, each
    {day, part, before?, after?}, or {day, part, known: false} from when a part is not known any more; `play`, the
    minutes by game of each week that was over."""

    changes: tuple[JSONObject, ...] = ()
    play: Mapping[str, Mapping[str, int]] = field(default_factory=dict)

    def to_json(self) -> JSONObject:
        return {"changes": [*self.changes], "play": {w: dict(m) for w, m in self.play.items()}}

    @classmethod
    def from_json(cls, data: JSONObject) -> TelemetryHistory:
        """What a store kept of `to_json()`."""
        changes, play = data.get("changes"), data.get("play")
        return cls(
            tuple(c for c in changes if isinstance(c, dict)) if isinstance(changes, list) else (),
            {
                w: {t: n for t, n in m.items() if isinstance(n, int)}
                for w, m in (play.items() if isinstance(play, dict) else ())
                if isinstance(m, dict)
            },
        )


class TelemetryStore(Protocol):
    """What holds the telemetry: one entry for each account, console and app, its document, its history, and the
    agreements that ended. Every method is called under TelemetryRecords' lock."""

    def entries(self, user: str | None = None) -> Sequence[StoredTelemetry]:
        """The account's entries, or everyone's, the first received first."""
        ...

    def document(self, key: tuple[str, str, str]) -> JSONObject | None:
        """An entry's document, as saved; None without such an entry."""
        ...

    def history(self, key: tuple[str, str, str]) -> TelemetryHistory | None:
        """An entry's history; None when it has none."""
        ...

    def save(self, entry: StoredTelemetry, document: JSONObject, history: TelemetryHistory | None) -> StoredTelemetry:
        """Keeps an entry whole, in place of the one of the same key, and forgets that an agreement had ended for it.
        A `seq` of 0 asks for the next one, which the store never gives twice; another is kept."""
        ...

    def drop(self, key: tuple[str, str, str], ended: str | None = None) -> None:
        """Erases an entry, its document and its history. With `ended`, its `consent`, that alone is remembered
        (L-5.10-29)."""
        ...

    def ended(self, key: tuple[str, str, str]) -> str | None:
        """The `consent` of the agreement that ended for this key; None when none did."""
        ...

    def forget(self, user: str) -> None:
        """Erases all of an account, what it stopped included (SPEC.md § 5.7)."""
        ...

    def rankings(self) -> JSONObject | None:
        """The rankings last kept, None when there are none: kept with the rest, so that a server that starts again
        does not count twice in a week (L-5.10-54)."""
        ...

    def keep_rankings(self, rankings: JSONObject | None) -> None:
        """Keeps these rankings in place of the last; None erases them."""
        ...


def compact(document: JSONObject) -> str:
    """A document's text, as it is kept and measured."""
    return json.dumps(document, ensure_ascii=False, separators=(",", ":"))


class MemoryTelemetry:
    """The telemetry, held in memory."""

    def __init__(self) -> None:
        # As texts, so that nobody changes what is kept through what was given.
        self._kept: dict[tuple[str, str, str], tuple[StoredTelemetry, str, str | None]] = {}
        self._ended: dict[tuple[str, str, str], str] = {}
        self._seq = 0
        self._rankings: str | None = None

    def entries(self, user: str | None = None) -> Sequence[StoredTelemetry]:
        return sorted((e for e, _, _ in self._kept.values() if user in (None, e.user)), key=lambda e: e.seq)

    def document(self, key: tuple[str, str, str]) -> JSONObject | None:
        found = self._kept.get(key)
        return _loaded(found[1]) if found is not None else None

    def history(self, key: tuple[str, str, str]) -> TelemetryHistory | None:
        found = self._kept.get(key)
        return TelemetryHistory.from_json(_loaded(found[2])) if found is not None and found[2] is not None else None

    def save(self, entry: StoredTelemetry, document: JSONObject, history: TelemetryHistory | None) -> StoredTelemetry:
        if entry.seq == 0:
            self._seq += 1
            entry = replace(entry, seq=self._seq)
        self._kept[entry.key] = entry, compact(document), compact(history.to_json()) if history is not None else None
        self._ended.pop(entry.key, None)
        return entry

    def drop(self, key: tuple[str, str, str], ended: str | None = None) -> None:
        self._kept.pop(key, None)
        if ended is not None:
            self._ended[key] = ended

    def ended(self, key: tuple[str, str, str]) -> str | None:
        return self._ended.get(key)

    def forget(self, user: str) -> None:
        self._kept = {k: v for k, v in self._kept.items() if k[0] != user}
        self._ended = {k: v for k, v in self._ended.items() if k[0] != user}

    def rankings(self) -> JSONObject | None:
        return _loaded(self._rankings) if self._rankings is not None else None

    def keep_rankings(self, rankings: JSONObject | None) -> None:
        self._rankings = compact(rankings) if rankings is not None else None


def _loaded(text: str) -> JSONObject:
    doc: JSONObject = json.loads(text)
    return doc


# The rules.


def _shorter(a: int | None, b: int | None) -> int | None:
    """The fewer of two durations in days, None being no limit."""
    return b if a is None else a if b is None else min(a, b)


def _in_effect(uses: Collection[str], settings: TelemetrySettings, told: int | None) -> tuple[str, ...]:
    """The uses that hold (L-5.10-22): none without one of view, statistics, messages and rankings, and not `rankings`
    where its user was `told` more accounts than the server asks for now (L-5.10-49)."""
    ranked = told is not None and told <= settings.rankings_accounts
    kept = tuple(u for u in USES if u in uses and u in settings.uses and (u != "rankings" or ranked))
    return kept if set(kept) & set(MAIN_USES) else ()


def _unread(uses: Collection[str]) -> tuple[str, ...]:
    """The sections that these uses do not read (L-5.10-44)."""
    return tuple(s for s in SECTIONS if s not in needed(uses))


def _items(part: str, value: JSONValue) -> dict[str, JSONValue]:
    """A part of a document by what tells its items apart."""
    if isinstance(value, dict):
        return {part: value}
    if not isinstance(value, list):
        return {}
    if part == "apps":
        return {str(a["app_id"]): a for a in value if isinstance(a, dict)}
    return {str(h.get("id") or f"name:{h.get('name')}"): h for h in value if isinstance(h, dict)}


def _without(history: TelemetryHistory, sections: Collection[str]) -> TelemetryHistory:
    """The history without these sections."""
    return TelemetryHistory(
        tuple(c for c in history.changes if c.get("part") not in sections), {} if "play" in sections else history.play
    )


class TelemetryRecords:
    """The telemetry of a server's accounts, on a `store`, by its owner's `settings`, which may be changed while the
    server runs.

    `devices(user)` gives the ids of the devices of an account, or of everyone's, that still have a token: what another
    one sent goes (L-5.10-33). `exists(user)` says whether there is such an account. `now` is the clock.
    `unchosen(entry)` is called when the use `messages` of an entry stops, by whatever way, before anything of it is
    erased: the messages chosen by it name its console no more (L-5.9-51).

    Whoever is not the account itself reads through `entries(use=...)`, `document(..., use=...)` and
    `history(..., use=...)`, which give only what that use is in effect for (L-5.10-27); a server's own pages alone do.
    Everything old goes when something is read or sent, and at `sweep()`, for a server to call once a day."""

    def __init__(
        self,
        store: TelemetryStore,
        settings: TelemetrySettings | None = None,
        *,
        devices: Callable[[str | None], Collection[str]],
        exists: Callable[[str], bool],
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
        unchosen: Callable[[StoredTelemetry], None] = lambda entry: None,
    ) -> None:
        self.store, self.now = store, now
        self._devices, self._exists, self._unchosen = devices, exists, unchosen
        self._lock = threading.RLock()
        self._swept: datetime | None = None
        self._settings = settings or TelemetrySettings()
        #: Whether the histories may still hold a section the server no longer wants: until the next sweep.
        self._changed = True

    @property
    def settings(self) -> TelemetrySettings:
        """What the server's owner decided. Set it to change it: what is no longer offered is erased at once
        (L-5.10-42). Without a use, no document is taken, and what is kept is still listed, given and erased by its
        user (L-5.10-5)."""
        return self._settings

    @settings.setter
    def settings(self, settings: TelemetrySettings) -> None:
        with self._lock:
            self._settings, self._changed = settings, True
            self.sweep()

    def offered(self) -> bool:
        """Whether the family is above 0: turned off, it stays there while something is kept (L-5.10-5)."""
        if self._settings.uses:
            return True
        with self._lock:
            self._sweep_when_due()
            return bool(self.store.entries())

    def announce(self) -> JSONObject:
        """The handshake's `telemetry` (L-5.10-1)."""
        return {"sections": [*self._settings.sections], "uses": [*self._settings.uses]}

    def limits(self) -> JSONObject:
        """The handshake's limits: no telemetry_history_days says that there is no limit (L-5.10-35)."""
        s = self._settings
        out: JSONObject = {"telemetry_size": s.size, "telemetry_days": s.days}
        if "history" in s.uses and s.history_days is not None:
            out["telemetry_history_days"] = s.history_days
        if "rankings" in s.uses:
            out["rankings_accounts"] = s.rankings_accounts  # L-5.10-46
        return out

    # What the server asks for.

    def asks(self) -> JSONObject | None:
        """The handshake's `asks`, the same for every caller (L-4.2-19, L-5.10-65); None while its owner proposes
        and requires nothing."""
        s = self._settings
        if not (s.required or s.proposed):
            return None
        said: JSONObject = {**self.announce(), "required": [*s.required], "proposed": [*s.proposed]}
        limits = self.limits()
        for key, limit in (("history_days", "telemetry_history_days"), ("rankings_accounts", "rankings_accounts")):
            if limit in limits:  # absent as they are in `limits` (L-5.10-66)
                said[key] = limits[limit]
        if s.held_from is not None:
            said["held_from"] = f"{s.held_from.astimezone(UTC):%Y-%m-%dT%H:%M:%SZ}"
        return {"telemetry": said}

    def lacking(self, agreed: object) -> tuple[str, ...]:
        """The uses the server requires that a pairing request's `agreed` lacks: with any, no code (L-5.10-73)."""
        return lacking(self._settings.required, agreed)

    def holds(self, user: str, device_id: str, paired: datetime, account: bool = True) -> bool:
        """Whether the device is held to what the server requires (L-5.10-75): `paired`, when it was; `account`,
        whether its token has that scope. A held device is answered `403` `agreement_required` everywhere but on the
        handshake, the account's routes and telemetry, until it meets what is required again (L-5.10-76); holding
        erases nothing and revokes nothing."""
        required = self._settings.required
        if not required:
            return False
        with self._lock:
            entries = [e for e in self._of(user) if e.device_id == device_id]
        return held(required, entries, paired, self.now(), held_from=self._settings.held_from, account=account)

    # What goes by itself.

    def sweep(self) -> None:
        """Erases what is too old, what a device that is gone sent, and what the owner no longer offers."""
        with self._lock:
            self._swept = self.now()
            known = self._devices(None)
            for e in self.store.entries():
                self._settle(e, known)
            if "rankings" not in self._settings.uses and self.store.rankings() is not None:
                self.store.keep_rankings(None)  # at once (L-5.10-56)
            self._changed = False

    def _sweep_when_due(self) -> None:
        """Once a minute at most: an entry read is settled in any case."""
        if self._changed or self._swept is None or abs(self.now() - self._swept) >= timedelta(minutes=1):
            self.sweep()

    def settle(self, user: str | None = None) -> None:
        """Erases what is to go of an account's telemetry, or, once a minute at most, of everyone's: for what depends
        on it."""
        with self._lock:
            if user is None:
                self._sweep_when_due()
            else:
                self._of(user)

    def _of(self, user: str) -> list[StoredTelemetry]:
        """The account's entries as they stand now, the last received first."""
        self._sweep_when_due()
        known = self._devices(user)
        kept = (self._settle(e, known) for e in self.store.entries(user))
        return [e for e in kept if e is not None][::-1]

    def _find(self, key: tuple[str, str, str]) -> StoredTelemetry | None:
        return next((e for e in self._of(key[0]) if e.key == key), None)

    def _settle(self, e: StoredTelemetry, known: Collection[str]) -> StoredTelemetry | None:
        """An entry once what is to go is gone; None when all of it is."""
        s = self._settings
        if e.device_id not in known:  # signed out or revoked: as if all was stopped (L-5.10-33)
            if self._exists(e.user):
                self._drop(e, e.consent)
            else:
                self.store.forget(e.user)
            return None
        uses = _in_effect(e.uses, s, e.rankings_accounts)
        days = _shorter(e.history_days, s.history_days)
        endless = "history" in uses and e.since is not None and days is None
        if e.received < f"{self.now() - timedelta(days=s.days):%Y-%m-%dT%H:%M:00Z}" and not endless:  # L-5.10-34
            self._drop(e)
            return None
        # A server that makes other uses of telemetry, none of which is this entry's, keeps nothing of the document; the
        # entry stays, for what was stopped is left out as long as the agreement is the same (L-5.10-30).
        wanted = s.sections if uses or not s.uses else ()
        unwanted = tuple(x for x in SECTIONS if x not in wanted or x not in needed(uses))
        first = self._first(days)
        aged = e.since is not None and (self._changed or (first is not None and e.since < first))
        if uses == e.uses and not set(e.sections) & set(unwanted) and not aged:
            return e
        document = self.store.document(e.key) or {}
        for section in unwanted:
            document.pop(section, None)
        history, since = None, None
        if e.since is not None and "history" in uses:
            held = self.store.history(e.key) or TelemetryHistory()
            history, since = self._trimmed(_without(held, unwanted), e.since, days)
        return self._save(replace(e, uses=uses, since=since), document, history, was=e)

    def _first(self, days: int | None) -> str | None:
        """The first day a history of `days` holds; None without a limit."""
        return None if days is None else (self.now().date() - timedelta(days=min(days, _DAYS_MOST))).isoformat()

    def _trimmed(self, history: TelemetryHistory, since: str, days: int | None) -> tuple[TelemetryHistory, str]:
        """The history and its first day, without what is older than `days` (L-5.10-36)."""
        first = self._first(days)
        if first is None:
            return history, since

        def held(week: str) -> bool:
            start = week_start(week)
            return start is not None and start.isoformat() >= first

        return TelemetryHistory(
            tuple(c for c in history.changes if str(c.get("day")) >= first),
            {w: m for w, m in history.play.items() if held(w)},
        ), max(since, first)

    def _drop(self, e: StoredTelemetry, ended: str | None = None) -> None:
        if "messages" in e.uses:
            self._unchosen(e)
        self.store.drop(e.key, ended)

    def _save(
        self,
        entry: StoredTelemetry,
        document: JSONObject,
        history: TelemetryHistory | None,
        *,
        was: StoredTelemetry | None,
    ) -> StoredTelemetry:
        if was is not None and "messages" in was.uses and "messages" not in entry.uses:
            self._unchosen(was)
        return self.store.save(
            replace(
                entry,
                sections=tuple(s for s in SECTIONS if s in document),
                size=len(compact(document).encode()),
                history_size=len(compact(history.to_json()).encode()) if history is not None else 0,
                rankings_accounts=entry.rankings_accounts if "rankings" in entry.uses else None,
            ),
            document,
            history,
        )

    # Reading.

    def entries(self, user: str | None = None, *, use: str | None = None) -> list[StoredTelemetry]:
        """The account's entries, or everyone's, the last received first; with `use`, those it is in effect for."""
        with self._lock:
            if user is not None:
                found = self._of(user)
            else:
                self.sweep()
                found = [*self.store.entries()][::-1]
        return [e for e in found if use is None or use in e.uses]

    def entry(self, user: str, console: str, homebrew: str) -> StoredTelemetry | None:
        with self._lock:
            return self._find((user, console, homebrew))

    def document(self, user: str, console: str, homebrew: str, *, use: str | None = None) -> JSONObject | None:
        """The document kept, as it would be sent, its uses those in effect; None without such an entry, or, with
        `use`, when it is not in effect, and for `rankings` what that use reads (L-5.10-44). Without `use`, it is for
        the account itself alone."""
        with self._lock:
            e = self._find((user, console, homebrew))
            if e is None or (use is not None and use not in e.uses):
                return None
            out: JSONObject = {"consent": e.consent, "uses": [*e.uses], "refused": [*e.refused]}
            if e.since is not None:
                out["history_days"] = e.history_days
            if e.rankings_accounts is not None:
                out["rankings_accounts"] = e.rankings_accounts
            kept = self.store.document(e.key) or {}
            unread = _unread((use,)) if use is not None else ()
            return {**out, **{k: v for k, v in kept.items() if k not in unread}}

    def history(self, user: str, console: str, homebrew: str, *, use: str | None = None) -> TelemetryHistory | None:
        """The history of a console for an app; None when there is none, or, with `use` (`view`, `statistics` or
        `messages`), when that is not in effect; the rankings read none. Without `use`, it is for the account itself
        alone (L-5.10-39)."""
        with self._lock:
            e = self._find((user, console, homebrew))
            if e is None or e.since is None or use == "rankings" or (use is not None and use not in e.uses):
                return None
            return self.store.history(e.key)

    @contextmanager
    def chosen(self, user: str, entries: Iterable[StoredTelemetry]) -> Iterator[list[StoredTelemetry]]:
        """Those of an account's `entries` that a message may still be chosen by, as they stand now: the use `messages`
        is in effect, under the agreement they were read with. None stops until the block is left, so that a message is
        written whole before, or not for it (L-5.9-51)."""
        asked = {(e.key, e.consent) for e in entries}
        with self._lock:
            yield [e for e in self._of(user) if (e.key, e.consent) in asked and "messages" in e.uses]

    def entry_json(self, e: StoredTelemetry) -> JSONObject:
        """An entry as its account reads it."""
        out: JSONObject = {
            "platform": e.platform,
            "console": e.console,
            "homebrew": e.homebrew,
            "received": e.received,
            "size": e.size,
            "device": e.device,
            "device_id": e.device_id,
            "uses": [*e.uses],
            "sections": [*e.sections],
            "refused": [*e.refused],
            "stopped": [*e.stopped],
        }
        if e.since is not None:
            out["history"] = {"since": e.since, "days": _shorter(e.history_days, self._settings.history_days)}
        return out

    # The rankings.

    def rankings(
        self,
        names: Mapping[Game, str],
        downloads: Callable[[date, Collection[str]], Iterable[Download] | None] = lambda first, users: None,
    ) -> Rankings | None:
        """The rankings of the week, as the settings show them; None without the use `rankings`. They are counted the
        first time they are asked for in a week and kept until the next (L-5.10-54), but counted again when the owner
        raised the number of accounts; a lower one waits for the next week, and people agree to it first.

        `names` are the library's games, the only ones ranked. `downloads(first, users)` gives what these accounts
        downloaded since that day, and is asked only of those who agreed to it (L-5.10-41); None when the activity does
        not go back that far. LanternApp.rankings() gives both."""
        with self._lock:
            s = self._settings
            if "rankings" not in s.uses:
                self._sweep_when_due()
                return None
            today = self.now().date()
            kept = Rankings.from_json(self.store.rankings())
            weeks = period_of(today)
            if kept is None or kept.period != (weeks[0], weeks[-1]) or kept.accounts < s.rankings_accounts:
                self.sweep()
                kept = self._count(today, names, downloads)
                self.store.keep_rankings(kept.to_json())
        reads = {"most-played": "play", "rising": "play", "most-installed": "apps"}
        shown = {
            kind: tuple(g for g in games if g not in s.unranked)
            for kind, games in kept.kinds.items()
            if kind in s.rankings and (reads[kind] in s.sections if kind in reads else "downloads" in s.uses)
        }
        return replace(kept, kinds=shown)

    def _count(
        self,
        today: date,
        names: Mapping[Game, str],
        downloads: Callable[[date, Collection[str]], Iterable[Download] | None],
    ) -> Rankings:
        shared = []
        for e in self.store.entries():
            if "rankings" in e.uses:
                document = self.store.document(e.key) or {}
                shared.append(
                    Shared(
                        account=e.user,
                        platform=e.platform,
                        console=e.console,
                        device_id=e.device_id,
                        uses=e.uses,
                        rankings_accounts=e.rankings_accounts,
                        play=document.get("play"),
                        apps=document.get("apps"),
                    )
                )
        first = today - timedelta(days=today.weekday(), weeks=PERIOD_WEEKS)
        found = downloads(first, {x.account for x in shared if "downloads" in x.uses})
        return count(shared, self._settings.rankings_accounts, today, names, found)

    # Writing.

    def put(
        self, user: str, console: str, homebrew: str, doc: JSONObject, *, platform: str, device: str, device_id: str
    ) -> tuple[StoredTelemetry, bool]:
        """Keeps a document that lantern.telemetry.read() gave, in place of the one before: its entry, and whether it is
        the first. ProblemError for one that is not taken, and what was kept stays."""
        key, s = (user, console, homebrew), self._settings
        consent, refused = str(doc["consent"]), _strings(doc.get("refused"))
        with self._lock:
            if device_id not in self._devices(user):  # gone since its request came
                raise unauthorized("Unknown, revoked or expired token.", invalid_token=True)
            mine = self._of(user)
            old = next((e for e in mine if e.key == key), None)
            if self.store.ended(key) == consent:  # L-5.10-31
                raise gone("Its user stopped this telemetry: nothing more is taken until they agree again.")
            stopped = old.stopped if old is not None and old.consent == consent else ()
            told = doc.get("rankings_accounts")
            told = told if isinstance(told, int) else None
            uses = _in_effect([u for u in _strings(doc["uses"]) if u not in stopped], s, told)
            if not uses:  # L-5.10-23
                raise ProblemError(403, "forbidden", "This server makes none of these uses of telemetry.")
            if old is None and len(mine) >= s.entries:
                raise ProblemError(
                    413, "too_large", f"This account has {s.entries} entries of telemetry here: stop one first."
                )
            document: JSONObject = {"app": doc["app"]}
            document.update({x: doc[x] for x in s.sections if x in doc and x not in stopped and x in needed(uses)})
            entry = StoredTelemetry(
                user=user,
                console=console,
                homebrew=homebrew,
                platform=platform,
                consent=consent,
                received=f"{self.now():%Y-%m-%dT%H:%M:00Z}",
                device=device,
                device_id=device_id,
                uses=uses,
                refused=tuple(x for x in refused if x in s.sections),
                stopped=stopped,
                rankings_accounts=told,
            )
            history = None
            if "history" in uses:
                days = doc["history_days"]
                entry = replace(entry, history_days=days if isinstance(days, int) else None)
                history, since = self._history(old, entry, document)
                entry = replace(entry, since=since)
            return self._save(entry, document, history, was=old), old is None

    def _history(
        self, old: StoredTelemetry | None, entry: StoredTelemetry, document: JSONObject
    ) -> tuple[TelemetryHistory, str]:
        """The history with what changed since the last document, dated by the day this one came (L-5.10-38), and its
        first day. It starts from nothing after a document without it (L-5.10-37)."""
        today = self.now().date().isoformat()
        had = self.store.history(old.key) if old is not None and old.since is not None else None
        since = old.since if old is not None and old.since is not None and had is not None else today
        before = (self.store.document(entry.key) or {}) if had is not None else {}
        gone_too = {*entry.refused, *_unread(entry.uses)}  # refused or read no more, it goes from the history too
        had = _without(had or TelemetryHistory(), gone_too)
        changes = [*had.changes]
        for part in _PARTS:
            if part in gone_too:
                continue
            if part not in document:  # not known is no change (L-5.10-16)
                if part in before:
                    changes.append({"day": today, "part": part, "known": False})
                continue
            was, now = _items(part, before.get(part)), _items(part, document[part])
            for item in sorted({*was, *now}):
                if was.get(item) != now.get(item):
                    change: JSONObject = {"day": today, "part": part}
                    if item in was:
                        change["before"] = was[item]
                    if item in now:
                        change["after"] = now[item]
                    changes.append(change)
        play = {**had.play, **_weeks_over(document.get("play"))}
        history = TelemetryHistory(tuple(changes), dict(sorted(play.items())))
        return self._trimmed(history, since, _shorter(entry.history_days, self._settings.history_days))

    # Stopping.

    def stop(self, user: str, console: str | None = None, homebrew: str | None = None) -> None:
        """Stops one entry, or all of the account's: erased, and only the agreement that ended is remembered, so that a
        console asleep does not put it back (L-5.10-29)."""
        with self._lock:
            for e in self._of(user):
                if console is None or (e.console, e.homebrew) == (console, homebrew):
                    self._drop(e, e.consent)

    def stop_choice(self, user: str, console: str, homebrew: str, choice: str) -> bool:
        """Stops a use or a section, and erases what was kept for it alone (L-5.10-28); False without such an entry."""
        with self._lock:
            e = self._find((user, console, homebrew))
            if e is None:
                return False
            uses = _in_effect([u for u in e.uses if u != choice], self._settings, e.rankings_accounts)
            if choice in e.uses and not uses:
                self._drop(e, e.consent)
                return True
            document = self.store.document(e.key) or {}
            history = self.store.history(e.key) if "history" in uses else None
            over = (*_unread(uses), *([choice] if choice in SECTIONS else []))
            for section in over:
                document.pop(section, None)
            history = _without(history, over) if history is not None and over else history
            stopped = e.stopped if choice in e.stopped else (*e.stopped, choice)
            self._save(
                replace(e, uses=uses, stopped=stopped, since=e.since if history is not None else None),
                document,
                history,
                was=e,
            )
            return True

    def device_gone(self, user: str, device_id: str) -> None:
        """A device signed out or was revoked: what it sent last goes, as if all was stopped (L-5.10-33)."""
        with self._lock:
            for e in self.store.entries(user):
                if e.device_id == device_id:
                    self._drop(e, e.consent)

    def forget(self, user: str) -> None:
        """An account deleted (SPEC.md § 5.7): even what it stopped."""
        with self._lock:
            self.store.forget(user)


def _strings(value: JSONValue) -> tuple[str, ...]:
    return tuple(x for x in value if isinstance(x, str)) if isinstance(value, list) else ()


def _weeks_over(play: JSONValue) -> dict[str, dict[str, int]]:
    """The minutes by game of the weeks a document covers whole: those of a week that is not over would only grow."""
    if not isinstance(play, dict):
        return {}
    day, last = week_start(play.get("first_week")), week_start(play.get("last_week"))
    partial, titles = _strings(play.get("partial")), play.get("titles")
    out: dict[str, dict[str, int]] = {}
    while day is not None and last is not None and day <= last:
        week = week_of(day)
        if week not in partial:
            out[week] = _played(titles, week)
        day += timedelta(weeks=1)
    return out


def _played(titles: JSONValue, week: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for t in titles if isinstance(titles, list) else ():
        weeks = t.get("weeks") if isinstance(t, dict) else None
        minutes = weeks.get(week) if isinstance(weeks, dict) else None
        if isinstance(t, dict) and isinstance(minutes, int) and minutes:
            out[str(t["title_id"])] = minutes
    return out


__all__ = [
    "MemoryTelemetry",
    "StoredTelemetry",
    "TelemetryHistory",
    "TelemetryRecords",
    "TelemetrySettings",
    "TelemetryStore",
    "compact",
]
