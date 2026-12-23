"""The rankings of a server's games (SPEC.md § 5.10, § 6.5): what its accounts play, have and download the most, counted
from those who agreed to it, once a week.

`count()` is the rule, on plain values; TelemetryRecords.rankings() (lantern.server.telemetry) keeps the week's, and
LanternApp gives them as sections. Accounts are counted, never their minutes nor their consoles (L-5.10-51), and what is
kept is the order alone: neither who, nor how many, nor how much (L-5.10-53).
"""

from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import date, timedelta

from lantern._base import JSONObject, JSONValue
from lantern.telemetry import WEEKS, week_of, week_start

#: A game: its platform and its title id.
Game = tuple[str, str]
#: The weeks of a ranking's period, all of them over.
PERIOD_WEEKS = 4
#: The minutes over the period from which an account counts for a game.
PLAYED_MINUTES = 30
#: The apps of a ranking, as a caller gets it: with fewer, it is not given.
FEWEST_APPS, MOST_APPS = 3, 20
#: What a server's rankings are called until it says otherwise.
TITLES: Mapping[str, str] = {
    "most-played": "Most played",
    "rising": "Rising",
    "most-installed": "Most installed",
    "most-downloaded": "Most downloaded",
}


@dataclass(frozen=True)
class Shared:
    """What a console sent, for the rankings: `uses` are those in effect, `rankings_accounts` the number of accounts its
    user was told, and `play` and `apps` those sections of its document, None when they are not known."""

    account: str
    platform: str
    console: str
    device_id: str
    uses: Collection[str]
    rankings_accounts: int | None
    play: JSONValue = None
    apps: JSONValue = None


@dataclass(frozen=True)
class Download:
    """A game that a device of an account downloaded, from its activity (SPEC.md § 5.8); `day` is YYYY-MM-DD, in UTC."""

    account: str
    device_id: str
    day: str
    platform: str
    title_id: str


@dataclass(frozen=True)
class Rankings:
    """The rankings counted on the day `calculated`, over the weeks of `period`, the first and the last: by kind, the
    games in order. `accounts` is how many each game had at least."""

    calculated: str
    period: tuple[str, str]
    accounts: int
    kinds: Mapping[str, tuple[Game, ...]] = field(default_factory=dict)

    def to_json(self) -> JSONObject:
        return {
            "calculated": self.calculated,
            "period": [*self.period],
            "accounts": self.accounts,
            "kinds": {k: [[*g] for g in games] for k, games in self.kinds.items()},
        }

    @classmethod
    def from_json(cls, data: JSONValue) -> Rankings | None:
        """What a store kept of `to_json()`; None for anything else, which is counted again."""
        if not isinstance(data, dict):
            return None
        calculated, period, accounts, kinds = (data.get(k) for k in ("calculated", "period", "accounts", "kinds"))
        if not (
            isinstance(calculated, str)
            and isinstance(period, list)
            and len(period) == 2
            and isinstance(accounts, int)
            and isinstance(kinds, dict)
        ):
            return None
        return cls(
            calculated,
            (str(period[0]), str(period[1])),
            accounts,
            {
                k: tuple((str(g[0]), str(g[1])) for g in games if isinstance(g, list) and len(g) == 2)
                for k, games in kinds.items()
                if isinstance(games, list)
            },
        )


def period_of(day: date, back: int = 0) -> list[str]:
    """The weeks of the period of what is counted on `day`, all over by then; with `back`, of the one so many periods
    before."""
    monday = day - timedelta(days=day.weekday())
    return [week_of(monday - timedelta(weeks=n + back * PERIOD_WEEKS)) for n in range(PERIOD_WEEKS, 0, -1)]


#: A console of an account: (account, platform, console).
_Console = tuple[str, str, str]


class _Play:
    """The minutes that the consoles sent, by game and week."""

    def __init__(self, shared: Iterable[Shared]) -> None:
        self.minutes: dict[tuple[_Console, str, str], int] = {}
        self.covered: dict[_Console, list[set[str]]] = {}
        for s in shared:
            if not isinstance(s.play, dict):
                continue
            console, play = (s.account, s.platform, s.console), s.play
            first, last, partial = (
                week_start(play.get("first_week")),
                week_start(play.get("last_week")),
                play.get("partial"),
            )
            if first is not None and last is not None:
                days = (first + timedelta(weeks=n) for n in range(WEEKS))
                weeks = {week_of(d) for d in days if d <= last} - {str(w) for w in _listed(partial)}
                self.covered.setdefault(console, []).append(weeks)
            for t in _listed(play.get("titles")):
                played = t.get("weeks") if isinstance(t, dict) else None
                if not isinstance(t, dict) or not isinstance(played, dict):
                    continue
                for week, n in played.items():
                    if isinstance(n, int):  # two apps of one console tell the same minutes: the greater
                        key = (console, str(t.get("title_id")), week)
                        self.minutes[key] = max(self.minutes.get(key, 0), n)

    def players(self, weeks: Collection[str], consoles: Collection[_Console] | None = None) -> dict[Game, set[str]]:
        """By game, the accounts that played it for PLAYED_MINUTES or more in these weeks, all their consoles added up;
        with `consoles`, on those alone."""
        sums: dict[tuple[str, Game], int] = {}
        for (console, title_id, week), n in self.minutes.items():
            if week in weeks and (consoles is None or console in consoles):
                account, platform, _ = console
                key = (account, (platform, title_id))
                sums[key] = sums.get(key, 0) + n
        out: dict[Game, set[str]] = {}
        for (account, game), n in sums.items():
            if n >= PLAYED_MINUTES:
                out.setdefault(game, set()).add(account)
        return out


def _listed(value: JSONValue) -> list[JSONValue]:
    return value if isinstance(value, list) else []


def count(
    shared: Iterable[Shared],
    accounts: int,
    day: date,
    names: Mapping[Game, str],
    downloads: Iterable[Download] | None = (),
) -> Rankings:
    """The rankings counted on `day`, of the games that `accounts` accounts or more count for (L-5.10-52).

    Of `shared`, only what has the use `rankings` in effect is read, from a user who was told `accounts` or fewer
    (L-5.10-49). `names` are the library's games, the only ones ranked: those that are equal come in the order of their
    names. `downloads` count for the devices with the use `downloads` too; None says that the activity does not go back
    to the first day of the period, and there is then no `most-downloaded`."""
    agreed = [
        s
        for s in shared
        if "rankings" in s.uses and s.rankings_accounts is not None and s.rankings_accounts <= accounts
    ]
    now, before = period_of(day), period_of(day, 1)

    def ordered(counted: Mapping[Game, set[str]], worth: Mapping[Game, int] | None = None) -> tuple[Game, ...]:
        """Those with enough accounts, by how many they are, or by `worth`, of which only what is above 0."""
        by = worth if worth is not None else {g: len(who) for g, who in counted.items()}
        kept = [g for g, who in counted.items() if g in names and len(who) >= accounts and by[g] > 0]
        return tuple(sorted(kept, key=lambda g: (-by[g], names[g].casefold(), g)))

    play = _Play(agreed)
    # Whoever's document does not say all of both periods would rise, or fall, for that alone.
    # Of two apps of one console, one that covers all of it is enough.
    whole = {console for console, sent in play.covered.items() if any({*now, *before} <= weeks for weeks in sent)}
    current, past = play.players(now, whole), play.players(before, whole)
    risen = {g: len(who) - len(past.get(g, ())) for g, who in current.items()}
    installed: dict[Game, set[str]] = {}
    for s in agreed:
        for a in _listed(s.apps):
            if isinstance(a, dict) and a.get("type") == "base":
                installed.setdefault((s.platform, str(a.get("title_id"))), set()).add(s.account)
    kinds = {
        "most-played": ordered(play.players(now)),
        "rising": ordered(current, risen),
        "most-installed": ordered(installed),
    }
    if downloads is not None:
        devices = {(s.account, s.device_id) for s in agreed if "downloads" in s.uses}
        got: dict[Game, set[str]] = {}
        for d in downloads:
            if (d.account, d.device_id) in devices and week_of(date.fromisoformat(d.day)) in now:
                got.setdefault((d.platform, d.title_id), set()).add(d.account)
        kinds["most-downloaded"] = ordered(got)
    return Rankings(day.isoformat(), (now[0], now[-1]), accounts, kinds)


__all__ = [
    "FEWEST_APPS",
    "MOST_APPS",
    "PERIOD_WEEKS",
    "PLAYED_MINUTES",
    "TITLES",
    "Download",
    "Game",
    "Rankings",
    "Shared",
    "count",
    "period_of",
]
