"""What slows a download (SPEC.md § 5.10, § 6.7): the server, the network, the console's own work, or its storage.

`Pace` is what a server says of itself with the bytes of a file, in the header Lantern-Pace: `LanternApp(pace=…)` sends
it, and the clients' `on_pace` hears it. `Download` is what an app measured of one download, `slowed_by()` its cause,
and `section()` makes of several the section `transfers` of telemetry, which leaves only for a user who agreed to it
(lantern.telemetry). Test vectors: vectors/transfers.json.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date, timedelta
from typing import NamedTuple

from lantern._generated.models import Maintenance, TelemetryTransferGroup, TelemetryTransfers

#: The header, the words this library knows of it, and whom a limit is placed on.
PACE_HEADER = "Lantern-Pace"
PACES = ("limited", "busy", "cold")
PACE_ON = ("account", "device")
#: A longer header is read as absent, and a limit ends within a week.
PACE_LIMIT = 256
PACE_LONGEST = 604800

#: The causes of a slow download, in the specification's order, and the links and storages it knows.
CAUSES = ("network", *PACES, "processing", "storage")
LINKS = ("wifi", "wired")
STORAGES = ("internal", "card")
#: The weeks a section covers at most, and what a download gave and lasted, at least, to count in it (L-5.10-60).
WEEKS = 4
COUNTED_BYTES = 200_000_000
COUNTED_SECONDS = 60

# An Item of RFC 9651, a token and its parameters; groups 1 and 2.
_KEY = r"[a-z*][a-z0-9_.*-]*"
_WORD = r"[A-Za-z*][A-Za-z0-9!#$%&'*+.^_`|~:/-]*"
_BARE = (
    rf"(?:-?[0-9]{{1,12}}\.[0-9]{{1,3}}|-?[0-9]{{1,15}}|{_WORD}|\"(?:[ !#-\[\]-~]|\\[\"\\])*\"|:[A-Za-z0-9+/=]*:"
    r"|\?[01]|@-?[0-9]{1,15}|%\"(?:[ !#$&-~]|%[0-9a-f]{2})*\")"
)
_PARAMETER = rf";[ ]*({_KEY})(?:=({_BARE}))?"
_ITEM = re.compile(rf"[ ]*({_WORD})((?:{_PARAMETER})*)[ ]*")
_PARAMETERS = re.compile(_PARAMETER)
_SECONDS = re.compile(r"[0-9]{1,15}")


@dataclass(frozen=True, slots=True)
class Pace:
    """What a server says of the bytes it sends (SPEC.md § 6.7): `limited`, it holds them back; `busy`, others download
    too; `cold`, the file comes from a slower place. With `limited` alone, `on` says whose limit it is (`account` or
    `device`, None for the server's) and `ends_in` in how many seconds it ends, None when it does not say."""

    word: str
    on: str | None = None
    ends_in: int | None = None

    def header(self) -> str:
        """The value of Lantern-Pace; ValueError for what the specification does not have."""
        ends = self.ends_in
        if (
            self.word not in PACES
            or self.on not in (None, *PACE_ON)
            or not (ends is None or 1 <= ends <= PACE_LONGEST)
            or (self.word != "limited" and (self.on, ends) != (None, None))
        ):
            raise ValueError(f"not a pace of SPEC.md § 6.7: {self}")
        return self.word + (f";on={self.on}" if self.on else "") + (f";for={ends}" if ends else "")

    def told_to_anyone(self) -> Pace:
        """Without whose limit it is: for a caller who has no account (L-6.7-3), and from a mirror or a peer, which
        know none (L-6.7-6)."""
        return Pace(self.word, None, self.ends_in)


def read_pace(value: str | None) -> Pace | None:
    """What a Lantern-Pace says; None for no header, one that cannot be read, one too long, and a word this library does
    not know. A parameter it does not know, or not of its form, is left out (L-6.7-7)."""
    if value is None or len(value.encode()) > PACE_LIMIT:
        return None
    item = _ITEM.fullmatch(value)
    if item is None or item[1] not in PACES:
        return None
    if item[1] != "limited":
        return Pace(item[1])
    given: dict[str, str] = {m[1]: m[2] or "" for m in _PARAMETERS.finditer(item[2])}
    ends = given.get("for", "")
    seconds = int(ends) if _SECONDS.fullmatch(ends) else 0
    on = given.get("on")
    return Pace("limited", on if on in PACE_ON else None, seconds if 1 <= seconds <= PACE_LONGEST else None)


class Heard(NamedTuple):
    """What a client's `on_pace` is given: of the file `sha256`, what its `source` (`server`, `mirror` or `peer`) says
    of itself with the bytes it begins to send, None when it says nothing; or, with `wait`, that it asked to come back
    later, and the seconds left until then.

    A hint for people: show it once the app saw for itself that it waits for the network (§ 6.7). Whether a file came
    from a peer matters too: such a download is not told in telemetry (L-5.10-59)."""

    sha256: str
    source: str
    pace: Pace | None
    wait: float = 0.0


OnPace = Callable[[Heard], None]
#: Whether a file waits for the end of a maintenance, SPEC.md § 4.4 (`on_maintenance` of the clients).
OnMaintenance = Callable[[Maintenance], bool]


def week_of(day: date) -> str:
    """The ISO 8601 week of a day, `2026-W52`: give the day in the console's own time zone."""
    year, week, _ = day.isocalendar()
    return f"{year:04}-W{week:02}"


@dataclass(frozen=True, slots=True)
class Download:
    """A download that ended, as its app measured it: the bytes this server and the mirrors it names gave, how many
    seconds it lasted, without the pauses, the console's sleep and the waits a server asked for (Retry-After), and the
    seconds `spent` on each of CAUSES: waiting for bytes counts as the word the server said then, `network` when it
    said none. `week` is the week it ended (week_of()). `link` and `storage` are None when they are not known
    or changed on the way, `bars` the Wi-Fi's, 0 to 3."""

    bytes: int
    seconds: float
    spent: Mapping[str, float] = field(default_factory=dict)
    week: str = ""
    link: str | None = None
    bars: int | None = None
    storage: str | None = None

    def counts(self) -> bool:
        """Whether it is long enough to say something (L-5.10-60)."""
        return self.bytes >= COUNTED_BYTES and self.seconds >= COUNTED_SECONDS

    def slowed_by(self) -> str | None:
        """The one of CAUSES that took 70 % of the time or more, None when none did (L-5.10-62)."""
        if self.seconds <= 0:
            return None
        return next((c for c in CAUSES if 10 * self.spent.get(c, 0) >= 7 * self.seconds), None)


def two_digits(number: int) -> int:
    """A number to two significant digits, a half up (L-5.10-61)."""
    unit: int = 10 ** max(0, len(str(number)) - 2)
    return (number + unit // 2) // unit * unit


def _median(values: Iterable[int]) -> int:
    ordered = sorted(values)
    return ordered[(len(ordered) - 1) // 2]


def _group(link: str | None, storage: str | None, of: Sequence[Download]) -> TelemetryTransferGroup:
    bars = [d.bars for d in of if link == "wifi" and d.bars is not None]
    causes = [d.slowed_by() for d in of]
    return TelemetryTransferGroup(
        link=link,
        bars=_median(bars) if bars else None,
        storage=storage,
        downloads=len(of),
        rate=two_digits(_median(int(d.bytes // d.seconds) for d in of)),
        slowed_by={c: causes.count(c) for c in CAUSES if c in causes},
    )


def section(downloads: Iterable[Download], today: date) -> TelemetryTransfers:
    """The section `transfers` of the week of `today`, in the console's own time zone, and of the three before: give it
    to telemetry.document(), which leaves it out unless the user agreed to it. An app may forget the downloads of
    earlier weeks, and those that do not count(). Give only what came from this server and from the mirrors it names
    (L-5.10-59)."""
    weeks = [week_of(today - timedelta(weeks=n)) for n in reversed(range(WEEKS))]
    groups: dict[tuple[str | None, str | None], list[Download]] = {}
    for d in downloads:
        if d.counts() and d.week in weeks:
            groups.setdefault((d.link, d.storage), []).append(d)
    return TelemetryTransfers(
        first_week=weeks[0],
        last_week=weeks[-1],
        groups=[_group(link, storage, of) for (link, storage), of in groups.items()],
    )


__all__ = [
    "CAUSES",
    "COUNTED_BYTES",
    "COUNTED_SECONDS",
    "LINKS",
    "PACES",
    "PACE_HEADER",
    "STORAGES",
    "WEEKS",
    "Download",
    "Heard",
    "OnMaintenance",
    "OnPace",
    "Pace",
    "read_pace",
    "section",
    "two_digits",
    "week_of",
]
