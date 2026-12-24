"""Telemetry (SPEC.md § 5.10): what a console tells a server about itself, once its user agreed to it.

For an app, before it sends anything: `plan()` says what to ask its user and what may leave, from what the server
announces and from the `Agreement` the app keeps; `document()` makes what is sent, of what was agreed to and of
nothing else. For whoever reads a document, `minutes_played()` tells what is not known from 0, and `read()` checks one
as a server must. The client's calls are LanternClient.send_telemetry() and its neighbours; a server's side is in
lantern.server.telemetry.
"""

from __future__ import annotations

import re
import secrets
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import date, timedelta
from typing import NamedTuple

from lantern._base import SCHEMA, DocumentError, JSONObject, JSONValue
from lantern._generated.models import (
    ClientApp,
    Handshake,
    HandshakeTelemetry,
    Section,
    Telemetry,
    TelemetryApp,
    TelemetryEntry,
    TelemetryHomebrew,
    TelemetryPlay,
    TelemetrySystem,
    TelemetryTransfers,
)
from lantern.errors import NewerSchema
from lantern.transfers import CAUSES, LINKS, STORAGES, week_of
from lantern.transfers import WEEKS as TRANSFER_WEEKS
from lantern.vocabulary import HOMEBREW_ID, WORD

#: The sections and the uses this library knows, in the specification's order: a client neither sends nor agrees to
#: another (L-5.10-4).
SECTIONS = ("system", "apps", "homebrew", "play", "transfers")
USES = ("view", "statistics", "messages", "rankings", "downloads", "history")
#: One of these at least: `downloads` and `history` only add to them.
MAIN_USES = ("view", "statistics", "messages", "rankings")
#: All that the use `rankings` reads of a document: accepted alone, nothing else leaves nor is kept (L-5.10-44,
#: L-5.10-45).
RANKED_SECTIONS = ("apps", "play")
#: The `kind` of a section that is a ranking (SPEC.md § 6.5), in the specification's order.
RANKINGS = ("most-played", "rising", "most-installed", "most-downloaded")
#: The weeks a document covers at most.
WEEKS = 12
#: The minutes of a week.
WEEK_MINUTES = 7 * 24 * 60
#: The form of a `consent`, of a console's id, and of a word of a profile (a model, a modified system).
CONSENT = re.compile(r"^[A-Za-z0-9_-]{16,64}\Z")
CONSOLE_ID = re.compile(r"^[A-Za-z0-9_-]{22,64}\Z")
_TOKEN = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}\Z")
_ID = re.compile(r"^[A-Za-z0-9._-]{1,128}\Z")
_WEEK = re.compile(r"^([0-9]{4})-W([0-9]{2})\Z")
_INT_LIMIT = (1 << 53) - 1


# Weeks.


def week_start(week: object) -> date | None:
    """The Monday of a week such as `2026-W52`; None when there is no such week."""
    m = _WEEK.match(week) if isinstance(week, str) else None
    try:
        return date.fromisocalendar(int(m[1]), int(m[2]), 1) if m else None
    except ValueError:
        return None


class Played(NamedTuple):
    """The minutes of a game in a week, None when they are not known; `whole` is False when the week is covered in
    part only."""

    minutes: int | None
    whole: bool


def minutes_played(document: Telemetry, title_id: str, week: str) -> Played:
    """What a document says of a game in a week. A week it does not cover is not known: never show it nor count it as
    0 (L-5.10-17)."""
    play, day = document.play, week_start(week)
    first, last = (week_start(play.first_week), week_start(play.last_week)) if play is not None else (None, None)
    if play is None or day is None or first is None or last is None or not first <= day <= last:
        return Played(None, False)
    weeks = next((t.weeks for t in play.titles if t.title_id == title_id), {})
    return Played(weeks.get(week, 0), week not in (play.partial or ()))


def ranking_of(section: Section) -> str | None:
    """Which of RANKINGS a section is, for an app that shows it under its own words, its first app being the first of
    the list; None for any other, a kind of a later version included: a shelf like another, with its title
    (L-6.5-2). Keep the order of its `apps` in both cases (L-6.5-1)."""
    return section.kind if section.kind in RANKINGS else None


def needed(uses: Collection[str]) -> tuple[str, ...]:
    """The sections that these uses read: two of them for `rankings` without view, statistics nor messages."""
    return RANKED_SECTIONS if set(uses) & set(MAIN_USES) == {"rankings"} else SECTIONS


# A document, checked.

_Good = Callable[[JSONValue], bool]


def _integer(value: JSONValue, top: int = _INT_LIMIT) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= top


def _positive(value: JSONValue) -> bool:
    return _integer(value) and value != 0


def _text(limit: int) -> _Good:
    return lambda v: (
        isinstance(v, str)
        and bool(v.strip())
        and len(v.encode()) <= limit
        and not any(ord(c) < 32 or 127 <= ord(c) < 160 for c in v)
    )


def _matches(pattern: re.Pattern[str]) -> _Good:
    return lambda v: isinstance(v, str) and pattern.match(v) is not None


def _is_list(value: JSONValue) -> bool:
    return isinstance(value, list)


def _is_object(value: JSONValue) -> bool:
    return isinstance(value, dict)


def _is_week(value: JSONValue) -> bool:
    return week_start(value) is not None


_version, _name = _text(64), _text(512)


def _fields(value: JSONValue, where: str, required: Mapping[str, _Good], optional: Mapping[str, _Good]) -> JSONObject:
    """The members of `value` the specification defines, checked; the others are dropped (L-5.10-21)."""
    if not isinstance(value, dict):
        raise DocumentError("not an object", where)
    out: JSONObject = {}
    for key, good in {**required, **optional}.items():
        if key not in value:
            if key in required:
                raise DocumentError(f"no {key}", where)
        elif not good(value[key]):
            raise DocumentError("not of the form of SPEC.md § 5.10", f"{where}.{key}")
        else:
            out[key] = value[key]
    return out


def _list(value: JSONValue, where: str, limit: int | None = None) -> list[JSONValue]:
    if not isinstance(value, list) or (limit is not None and len(value) > limit):
        raise DocumentError("not a list" + (f" of {limit} at most" if limit else ""), where)
    return value


def _words(value: JSONValue, where: str) -> list[str]:
    out = [w for w in _list(value, where, 32) if isinstance(w, str) and WORD.match(w)]
    if out != value or len(set(out)) != len(out):
        raise DocumentError("not lower-case words, each once", where)
    return out


def _once(ids: Iterable[JSONValue], where: str, what: str) -> None:
    seen = [str(i) for i in ids]
    if len(set(seen)) != len(seen):
        raise DocumentError(f"{what} twice", where)


def _read_system(value: JSONValue, where: str) -> JSONValue:
    out = _fields(
        value,
        where,
        {},
        {"model": _matches(_TOKEN), "version": _version, "custom": _is_object, "modules": _is_list},
    )
    if "custom" in out:
        out["custom"] = _fields(out["custom"], f"{where}.custom", {"name": _matches(_TOKEN)}, {"version": _version})
    if "modules" in out:
        out["modules"] = [
            _fields(m, f"{where}.modules[{i}]", {"name": _name}, {"id": _matches(HOMEBREW_ID), "version": _version})
            for i, m in enumerate(_list(out["modules"], f"{where}.modules", 64))
        ]
    return out


def _read_apps(value: JSONValue, where: str) -> JSONValue:
    required: dict[str, _Good] = {
        "title_id": _matches(_ID),
        "app_id": _matches(_ID),
        "type": _matches(WORD),
        "version_code": _integer,
    }
    out = [_fields(a, f"{where}[{i}]", required, {"version_name": _version}) for i, a in enumerate(_list(value, where))]
    _once((a["app_id"] for a in out), where, "an app_id")
    return [*out]


def _read_homebrew(value: JSONValue, where: str) -> JSONValue:
    optional: dict[str, _Good] = {
        "id": _matches(HOMEBREW_ID),
        "name": _name,
        "version": _version,
        "build": _integer,
        "source": lambda v: v in ("server", "manual"),
    }
    out = [_fields(h, f"{where}[{i}]", {}, optional) for i, h in enumerate(_list(value, where))]
    if any("id" not in h and "name" not in h for h in out):
        raise DocumentError("a homebrew has its id or, without one, its name", where)
    return [*out]


def _read_play(value: JSONValue, where: str) -> JSONValue:
    out = _fields(
        value, where, {"first_week": _is_week, "last_week": _is_week, "titles": _is_list}, {"partial": _is_list}
    )
    first, last = week_start(out["first_week"]), week_start(out["last_week"])
    assert first is not None
    assert last is not None
    if not timedelta(0) <= last - first < timedelta(weeks=WEEKS):
        raise DocumentError(f"covers 1 to {WEEKS} weeks, first_week to last_week", where)

    def covered(week: JSONValue) -> bool:
        day = week_start(week)
        return day is not None and first <= day <= last

    partial = _list(out.get("partial", []), f"{where}.partial")
    if not all(covered(w) for w in partial):
        raise DocumentError("a week that play does not cover", f"{where}.partial")
    _once(partial, f"{where}.partial", "a week")
    titles: list[JSONObject] = []
    for i, t in enumerate(_list(out["titles"], f"{where}.titles")):
        at = f"{where}.titles[{i}]"
        title = _fields(t, at, {"title_id": _matches(_ID), "weeks": _is_object}, {})
        weeks = title["weeks"]
        assert isinstance(weeks, dict)
        if not all(covered(w) and _integer(n, WEEK_MINUTES) for w, n in weeks.items()):
            raise DocumentError(f"minutes, {WEEK_MINUTES} at most, by week that play covers", f"{at}.weeks")
        titles.append({"title_id": title["title_id"], "weeks": dict(weeks)})
    _once((t["title_id"] for t in titles), f"{where}.titles", "a title_id")
    out["titles"] = [*titles]
    return out


def _read_transfers(value: JSONValue, where: str) -> JSONValue:
    """A cause this library does not know is left out, with a group of a link or a storage it does not know, and the
    rest is taken (L-5.10-63)."""
    out = _fields(value, where, {"first_week": _is_week, "last_week": _is_week, "groups": _is_list}, {})
    first, last = week_start(out["first_week"]), week_start(out["last_week"])
    assert first is not None
    assert last is not None
    if not timedelta(0) <= last - first < timedelta(weeks=TRANSFER_WEEKS):
        raise DocumentError(f"covers 1 to {TRANSFER_WEEKS} weeks, first_week to last_week", where)
    groups: list[JSONObject] = []
    for i, g in enumerate(_list(out["groups"], f"{where}.groups")):
        at = f"{where}.groups[{i}]"
        group = _fields(
            g,
            at,
            {"downloads": _positive, "rate": _positive, "slowed_by": _is_object},
            {"link": _matches(WORD), "storage": _matches(WORD), "bars": lambda v: _integer(v, 3)},
        )
        if group.get("link", LINKS[0]) not in LINKS or group.get("storage", STORAGES[0]) not in STORAGES:
            continue
        if "bars" in group and group.get("link") != "wifi":
            raise DocumentError("bars goes with the link wifi alone", at)
        slowed = group["slowed_by"]
        assert isinstance(slowed, dict)
        if not all(WORD.match(cause) and _positive(n) for cause, n in slowed.items()):
            raise DocumentError("a number of downloads, 1 or more, by cause", f"{at}.slowed_by")
        known = {cause: n for cause, n in slowed.items() if cause in CAUSES and isinstance(n, int)}
        downloads = group["downloads"]
        assert isinstance(downloads, int)
        if sum(known.values()) > downloads:
            raise DocumentError("more downloads than the group has", f"{at}.slowed_by")
        group["slowed_by"] = {**known}
        groups.append(group)
    _once((f"{g.get('link')} {g.get('storage')}" for g in groups), f"{where}.groups", "a link and storage")
    out["groups"] = [*groups]
    return out


_READERS: Mapping[str, Callable[[JSONValue, str], JSONValue]] = {
    "system": _read_system,
    "apps": _read_apps,
    "homebrew": _read_homebrew,
    "play": _read_play,
    "transfers": _read_transfers,
}


def read(doc: JSONValue) -> JSONObject:
    """What a telemetry document says, checked as a server must (L-5.10-20) and without what SPEC.md § 5.10 does not
    define (L-5.10-21), its `schema` with them; DocumentError otherwise."""
    where = "telemetry"
    out = _fields(
        doc, where, {"consent": _matches(CONSENT), "uses": _is_list, "app": _is_object}, {"refused": _is_list}
    )
    assert isinstance(doc, dict)
    uses = _words(out["uses"], f"{where}.uses")
    if not set(MAIN_USES) & set(uses):
        raise DocumentError("one of view, statistics, messages and rankings at least", f"{where}.uses")
    if "history" in uses:
        days = doc.get("history_days", 0)
        if not (days is None or (_integer(days) and days)):
            raise DocumentError(
                "history needs the days its user was told, or null without a limit", f"{where}.history_days"
            )
        out["history_days"] = days
    if "rankings" in uses:
        accounts = doc.get("rankings_accounts")
        if not _positive(accounts):
            raise DocumentError("rankings needs the number of accounts its user was told", f"{where}.rankings_accounts")
        out["rankings_accounts"] = accounts
    refused = _words(out.get("refused", []), f"{where}.refused")
    out["refused"] = [*refused]
    out["app"] = _fields(out["app"], f"{where}.app", {"name": _name, "version": _name}, {})
    for section, reader in _READERS.items():
        if section in doc:
            if section in refused:
                raise DocumentError("both sent and refused", f"{where}.{section}")
            out[section] = reader(doc[section], f"{where}.{section}")
    return out


# The agreement.


def new_console_id() -> str:
    """A console's id (L-5.10-19), of 128 random bits. Draw one for each server and each account of it, never from the
    hardware nor from the account, and keep it; the apps of one author may share it on one console."""
    return secrets.token_urlsafe(16)


def longer(a: int | None, b: int | None) -> bool:
    """Whether a history of `a` days is longer than one of `b`, None being no limit."""
    return b is not None and (a is None or a > b)


@dataclass(frozen=True, slots=True)
class Choice:
    """Sections and uses; `history_days` counts only with the use `history`: the days it is kept, None without a
    limit, which the screen says so (L-5.10-35). `rankings_accounts` is there with the use `rankings`: how many accounts
    a game needs to be in a list that every user of the server sees. The screen says both, and at 1 or 2 that others may
    guess who plays (L-5.10-58)."""

    sections: tuple[str, ...]
    uses: tuple[str, ...]
    history_days: int | None = 0
    rankings_accounts: int | None = None


@dataclass(frozen=True, slots=True)
class Agreement:
    """What a user agreed to, for one server, one account and one app: what the app keeps, and nobody else's
    (L-5.10-13). `told_*` is what the screen named, `sections` and `uses` what they accepted of it, `consent` the word
    drawn when they did; the days of a history are 0 when there is none, None without a limit; the accounts of the
    rankings are None when there is none.

    Made by `Plan.answered()`, and changed by `without()`, `taking()` and `ended()`: an agreement never grows
    otherwise. Forget it when the user signs out (§ 5.10): pairing again asks again."""

    consent: str | None = None
    told_sections: tuple[str, ...] = ()
    told_uses: tuple[str, ...] = ()
    told_history_days: int | None = 0
    sections: tuple[str, ...] = ()
    uses: tuple[str, ...] = ()
    history_days: int | None = 0
    told_rankings_accounts: int | None = None
    rankings_accounts: int | None = None

    def without(self, *choices: str) -> Agreement:
        """Its user stopped these uses or sections: they are not asked again. Tell the server too, before anything
        else is sent: LanternClient.stop_telemetry() (L-5.10-11, L-5.10-12)."""
        uses = tuple(u for u in self.uses if u not in choices)
        return replace(
            self,
            sections=tuple(s for s in self.sections if s not in choices),
            uses=uses,
            history_days=self.history_days if "history" in uses else 0,
            rankings_accounts=self.rankings_accounts if "rankings" in uses else None,
        )

    def ended(self) -> Agreement:
        """Its user stopped it all, here or elsewhere: the server's `410` says so (lantern.Gone, L-5.10-32)."""
        return self.without(*self.sections, *self.uses)

    def taking(self, entry: TelemetryEntry) -> Agreement:
        """With what its user stopped at the server, as the entry says: their own choice too (L-5.10-32)."""
        return self.without(*entry.stopped)

    def to_json(self) -> JSONObject:
        """To keep it, on the device."""
        told: JSONObject = {"sections": [*self.told_sections], "uses": [*self.told_uses]}
        if self.told_history_days != 0:
            told["history_days"] = self.told_history_days
        if self.told_rankings_accounts is not None:
            told["rankings_accounts"] = self.told_rankings_accounts
        out: JSONObject = {"schema": SCHEMA, "told": told, "sections": [*self.sections], "uses": [*self.uses]}
        if self.consent is not None:
            out["consent"] = self.consent
        if "history" in self.uses:
            out["history_days"] = self.history_days
        if "rankings" in self.uses and self.rankings_accounts is not None:
            out["rankings_accounts"] = self.rankings_accounts
        return out

    @classmethod
    def from_json(cls, data: JSONValue) -> Agreement:
        """What `to_json()` gave; DocumentError otherwise. NewerSchema for what a newer version wrote: nothing is
        agreed then, and it is not to be written over."""
        doc = _fields(
            data,
            "agreement",
            {"told": _is_object, "sections": _is_list, "uses": _is_list},
            {
                "schema": _integer,
                "consent": _matches(CONSENT),
                "history_days": lambda v: v is None or _integer(v),
                "rankings_accounts": _positive,
            },
        )
        schema = doc.get("schema", SCHEMA)
        if isinstance(schema, int) and schema > SCHEMA:
            raise NewerSchema("telemetry agreement", schema)
        told = _fields(
            doc["told"],
            "agreement.told",
            {"sections": _is_list, "uses": _is_list},
            {"history_days": lambda v: v is None or _integer(v), "rankings_accounts": _positive},
        )

        def days(value: JSONValue) -> int | None:
            return value if isinstance(value, int) else None

        kept, accounts = days(doc.get("history_days", 0)), days(doc.get("rankings_accounts"))
        consent = doc.get("consent")
        return cls(
            consent=consent if isinstance(consent, str) else None,
            told_sections=tuple(_words(told["sections"], "agreement.told.sections")),
            told_uses=tuple(_words(told["uses"], "agreement.told.uses")),
            told_history_days=days(told["history_days"]) if "history_days" in told else kept,
            sections=tuple(_words(doc["sections"], "agreement.sections")),
            uses=tuple(_words(doc["uses"], "agreement.uses")),
            history_days=kept,
            told_rankings_accounts=days(told.get("rankings_accounts", accounts)),
            rankings_accounts=accounts,
        )


@dataclass(frozen=True, slots=True)
class Plan:
    """What `plan()` found: `ask`, what to ask the user, None when there is nothing to; `send`, what may leave, None
    when nothing may; `refused`, the sections the server wants that they were asked for and refused."""

    ask: Choice | None
    send: Choice | None
    refused: tuple[str, ...]
    agreed: Agreement

    def answered(self, sections: Collection[str] = (), uses: Collection[str] = ()) -> Agreement:
        """The agreement once the user answered what `ask` named: with `sections` and `uses`, what they accepted of
        it; with neither, they refused, and are not asked again (L-5.10-9). What they agreed to before stands.

        The screen names the server, each section, each use, how long a history is kept, who reads it, and for the
        rankings that every user sees them and how many accounts a game needs (L-5.10-58); no choice is shown as already
        made; and refusing is on it too, in one act, with the same weight (L-5.10-6 to L-5.10-8).
        """
        ask, old = self.ask, self.agreed
        if ask is None:
            raise ValueError("there was nothing to ask")
        if not (set(sections) <= set(ask.sections) and set(uses) <= set(ask.uses)):
            raise ValueError("only what the user was asked can be agreed to")
        told_history = ask.history_days if "history" in ask.uses else old.told_history_days
        return Agreement(
            # Drawn each time they agree to something, and only then (L-5.10-14).
            consent=secrets.token_urlsafe(16) if sections or uses else old.consent,
            told_sections=_ordered(SECTIONS, (*old.told_sections, *ask.sections)),
            told_uses=_ordered(USES, (*old.told_uses, *ask.uses)),
            told_history_days=told_history,
            sections=_ordered(SECTIONS, (*old.sections, *sections)),
            uses=_ordered(USES, (*old.uses, *uses)),
            history_days=ask.history_days if "history" in uses else old.history_days,
            told_rankings_accounts=ask.rankings_accounts if "rankings" in ask.uses else old.told_rankings_accounts,
            rankings_accounts=ask.rankings_accounts if "rankings" in uses else old.rankings_accounts,
        )


def _ordered(every: Sequence[str], some: Collection[str]) -> tuple[str, ...]:
    return tuple(x for x in every if x in some)


def plan(
    telemetry: HandshakeTelemetry | None,
    history_days: int | None,
    agreed: Agreement | None = None,
    rankings_accounts: int | None = None,
) -> Plan:
    """What an app asks its user, and what it may send (L-5.10-4, L-5.10-6, L-5.10-10), from the handshake's
    `telemetry`, from `limits.telemetry_history_days` (None when it is absent: no limit), from the agreement it kept,
    None before the first, and from `limits.rankings_accounts` (None when it is absent: read as 1, never as a safer
    number, L-5.10-47). `plan_of()` takes the handshake itself.

    Rankings of fewer accounts than its user was told are asked again, alone, and left out of what is sent until they
    answer (L-5.10-50)."""
    agreed, accounts = agreed or Agreement(), rankings_accounts or 1
    wanted = _ordered(SECTIONS, telemetry.sections if telemetry is not None else ())
    offered = _ordered(USES, telemetry.uses if telemetry is not None else ())
    refused = tuple(s for s in wanted if s in agreed.told_sections and s not in agreed.sections)
    if not set(offered) & set(MAIN_USES):
        return Plan(None, None, refused, agreed)
    ask = Choice(
        tuple(s for s in wanted if s not in agreed.told_sections),
        tuple(u for u in offered if u not in agreed.told_uses),
    )
    if (
        "history" in offered
        and "history" in agreed.uses
        and longer(history_days, agreed.history_days)
        and longer(history_days, agreed.told_history_days)  # not again what they refused
    ):
        ask = replace(ask, uses=(*ask.uses, "history"))
    if "history" in ask.uses:
        ask = replace(ask, history_days=history_days)
    told = agreed.told_rankings_accounts
    fewer = "rankings" in agreed.uses and (agreed.rankings_accounts is None or accounts < agreed.rankings_accounts)
    if fewer and "rankings" in offered and (told is None or accounts < told):  # not again what they refused
        ask = replace(ask, uses=(*ask.uses, "rankings"))
    if "rankings" in ask.uses:
        ask = replace(ask, rankings_accounts=accounts)
    uses = tuple(u for u in offered if u in agreed.uses and not (u == "rankings" and fewer))
    send = Choice(tuple(s for s in wanted if s in agreed.sections and s in needed(uses)), uses)
    if "history" in send.uses:
        send = replace(send, history_days=agreed.history_days)
    if "rankings" in send.uses:
        send = replace(send, rankings_accounts=agreed.rankings_accounts)
    may = agreed.consent is not None and set(send.uses) & set(MAIN_USES)
    return Plan(ask if ask.sections or ask.uses else None, send if may else None, refused, agreed)


def plan_of(hello: Handshake, agreed: Agreement | None = None) -> Plan:
    """`plan()` for the handshake a client read: nothing is asked nor sent where the family is at 0."""
    offered = hello.features.get("telemetry", 0) == SCHEMA
    limits = hello.limits
    return plan(
        hello.telemetry if offered else None,
        limits.telemetry_history_days if limits else None,
        agreed,
        limits.rankings_accounts if limits else None,
    )


def document(
    planned: Plan,
    app: ClientApp,
    *,
    system: TelemetrySystem | None = None,
    apps: Sequence[TelemetryApp] | None = None,
    homebrew: Sequence[TelemetryHomebrew] | None = None,
    play: TelemetryPlay | None = None,
    transfers: TelemetryTransfers | None = None,
) -> Telemetry | None:
    """The document to send, of what `planned` lets leave and of nothing else: a section given that its user did not
    agree to, or that the server does not want, is left out. None when nothing may be sent. A section that the app
    could not read stays None, which says that it is not known; one with nothing in it is an empty list (L-5.10-16).

    DocumentError for what a server would refuse. Never put in it a day or an hour, a user's name or which user played,
    a serial number, an address, a region, a language or the space left (L-5.10-18)."""
    send, consent = planned.send, planned.agreed.consent
    if send is None or consent is None:
        return None
    history = "history" in send.uses
    made = Telemetry(
        schema=SCHEMA,
        consent=consent,
        uses=[*send.uses],
        history_days=send.history_days if history else None,
        rankings_accounts=send.rankings_accounts,
        refused=[*planned.refused],
        app=app,
        system=system if "system" in send.sections else None,
        apps=[*apps] if apps is not None and "apps" in send.sections else None,
        homebrew=[*homebrew] if homebrew is not None and "homebrew" in send.sections else None,
        play=play if "play" in send.sections else None,
        transfers=transfers if "transfers" in send.sections else None,
        nulls=frozenset({"history_days"} if history and send.history_days is None else ()),
    )
    return Telemetry.from_json({"schema": SCHEMA, **read(made.to_json())}, "telemetry")


__all__ = [
    "CONSENT",
    "CONSOLE_ID",
    "MAIN_USES",
    "RANKED_SECTIONS",
    "RANKINGS",
    "SECTIONS",
    "USES",
    "WEEKS",
    "Agreement",
    "Choice",
    "Plan",
    "Played",
    "document",
    "longer",
    "minutes_played",
    "needed",
    "new_console_id",
    "plan",
    "plan_of",
    "ranking_of",
    "read",
    "week_of",
    "week_start",
]
