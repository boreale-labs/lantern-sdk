"""The line for a server's files (SPEC.md § 25): what `LanternApp(queue=…)` asks.

A server whose bytes are too few for all who want them serves some at a good speed, while the others wait and are told
where they stand. Who waits, for how long and who goes first are the application's: LanternApp decides nothing. It asks
before it sends the bytes of an app or of a homebrew, and says what it was told:

    class Slots:
        def place(self, caller: LineCaller, file: LineFile) -> QueuePlace | None:
            '''None: it is served; else where it stands.'''
        def look(self, caller: LineCaller) -> QueuePlace: ...       # free, full, waiting or turn
        def leave(self, caller: LineCaller) -> None: ...            # it gives its place, or its turn, back
        def use_pass(self, caller: LineCaller) -> QueuePlace | None: ...    # None: no place, or no pass left

    app = LanternApp(library, uid=…, name=…, queue=Slots())
    app.turn_came(caller.key, hold=60)      # a turn has come: its device is told at once

What the application sees to:

- A device has one place, whatever it opens: `caller.key` names it (L-25.3-1).
- `file.can_wait` is False for a client older than the line. It takes its place like another, but is never told: the
  bytes are sent, and holding them back until its turn is the application's, around the answer's body, as for the pace
  (L-25.1-5, `lantern.server.pace`). So is knowing when an answer ended.
- An answer that began goes on to its end (L-25.1-6). `keep` holds a place whose device is silent, and a maintenance
  does not count in it (L-25.3-4, L-25.3-6): `app.maintenance.active` says when there is one.
- Nothing of the others is told but `position` and `wait` (L-25.1-9, L-25.4-5). `passes` is the account's own.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final, Protocol

from lantern._base import SCHEMA, JSONObject
from lantern._generated.models import QueuePlace
from lantern.line import HOLD, RETRY, read_place
from lantern.server.http import ProblemError
from lantern.server.library import Account

#: The bounds of `keep`, in seconds (SPEC.md § 25.1).
_KEEP: Final = (60, 86_400)


@dataclass(frozen=True, slots=True)
class LineCaller:
    """Who asks. `key` names its device, and holds no address nor token: it can be kept, and given to `turn_came()`.
    `user`: whose places are served in turn (L-25.3-3), None for a caller without a token. `address`: its network
    address, as the server sees it."""

    key: str
    user: str | None
    address: str
    account: Account


@dataclass(frozen=True, slots=True)
class LineFile:
    """What it asks for: a file, the `length` bytes of it to be sent, and whether its client can wait."""

    sha256: str
    size: int
    length: int
    can_wait: bool


class FileLine(Protocol):
    """An application's line. Any thread may call it. A ProblemError it raises is the answer; when place() fails
    otherwise, the failure is logged and the file is sent."""

    def place(self, caller: LineCaller, file: LineFile) -> QueuePlace | None:
        """A device asks for the bytes of a file, and takes a place when it has to wait: None when they are sent now."""

    def look(self, caller: LineCaller) -> QueuePlace:
        """Where a device stands. It takes no place, and keeps the one it has (L-25.2-2)."""

    def leave(self, caller: LineCaller) -> None:
        """It gives its place or its turn back, if it has one."""

    def use_pass(self, caller: LineCaller) -> QueuePlace | None:
        """Has its place go before the others, for one of its account's passes, and none when it does already
        (L-25.4-1). None when it has no place, when its turn has come, or when no pass is left."""


def place_document(place: QueuePlace) -> JSONObject:
    """What is said of a place (SPEC.md § 25.1, § 25.2): only what goes with its state and is of its form. A place that
    waits always has its `retry` and its `keep`, twice as long at least."""
    said = read_place(place)
    if said is None:
        raise ValueError(f"the state of a place is free, full, waiting or turn, not {place.state!r}")
    if said.state == "waiting":
        least = max(_KEEP[0], 2 * (said.retry or RETRY))
        said.keep = max(least, min(place.keep if place.keep is not None else least, _KEEP[1]))
    said.priority = said.priority or None
    return said.to_json()


def queued(place: QueuePlace) -> ProblemError:
    """The answer to a client that waits (L-25.1-2)."""
    doc = place_document(place)
    return ProblemError(
        503,
        "queued",
        "Others are served first. It begins by itself when its turn comes.",
        title="Waiting for its turn",
        headers={"Retry-After": str(doc["retry"]), "Lantern-Pace": "busy", "Cache-Control": "no-store"},
        members={"queue": doc},
    )


def turn_event(key: str, hold: int) -> JSONObject:
    """What the event `turn` holds (SPEC.md § 18.2), and for whom: that is not told."""
    if not HOLD[0] <= hold <= HOLD[1]:
        raise ValueError(f"hold is {HOLD[0]} to {HOLD[1]} seconds (SPEC.md § 18.2)")
    return {"schema": SCHEMA, "hold": hold, "key": key}


__all__ = ["FileLine", "LineCaller", "LineFile", "QueuePlace", "place_document", "queued", "turn_event"]
