"""The line for a server's files (SPEC.md § 25): what is read of a place in it. Test vectors: `vectors/queue.json`.

A server that cannot send its files to everyone at a good speed has some devices wait, and tells each its place. It is
no failure: the download begins by itself when its turn comes.

    def waiting(place: QueuePlace) -> bool:         # each time the server says where this device stands
        screen.waiting(place.position, place.wait)  # "4th in line, about 6 minutes"
        return not screen.cancelled

    client = LanternClient(url, on_queue=waiting)

Without `on_queue` the server is not told that this client can wait, and sends the bytes slowly while others wait. The
server's side is in `lantern.server.line`."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Final

from lantern._base import DocumentError, JSONValue
from lantern._generated.models import QueuePlace

__all__ = ["CAN_WAIT", "HOLD", "QUEUE_HEADER", "RETRY", "STATES", "OnQueue", "can_wait", "may_take", "read_place"]

#: The header by which a client says that it can wait its turn, and its value.
QUEUE_HEADER, CAN_WAIT = "Lantern-Queue", "?1"
STATES: Final = ("free", "full", "waiting", "turn")
#: The seconds before a client asks again, when an answer does not say.
RETRY = 60
#: For how long a turn waits for its device, in seconds (the event `turn`, SPEC.md § 18.2).
HOLD: Final = (10, 600)
_BOUNDS: Final = {
    "position": (1, 1_000_000),
    "wait": (0, 604_800),
    "retry": (1, 300),
    "keep": (60, 86_400),
    "passes": (0, 1000),
}
_WAITING: Final = ("retry", "keep")
# An Item of RFC 9651 that is a boolean; its parameters, of which none is known, are passed over.
_TRUE = re.compile(r" *\?1(?: *;[\x20-\x7e]*)? *")

#: Whether a file goes on waiting for its turn (`on_queue` of the clients).
OnQueue = Callable[[QueuePlace], bool]


def can_wait(header: str | None) -> bool:
    """Whether a request's Lantern-Queue says that its client can wait."""
    return header is not None and _TRUE.fullmatch(header) is not None


def read_place(
    said: QueuePlace | JSONValue, *, queued: bool = False, retry_after: int | None = None
) -> QueuePlace | None:
    """What a client reads of its place (L-25.5-5): None when it is absent or cannot be read, and without the fields
    that are not of their form or do not go with its state. `queued`: it is the member of a 503 `queued`, whose
    Retry-After is `retry_after`: then it always waits. A place that waits always has its `retry` and its `keep`."""
    if not isinstance(said, QueuePlace):
        try:
            said = QueuePlace.from_json(said)
        except DocumentError:
            said = None
    if said is None or said.state not in STATES or (queued and said.state != "waiting"):
        if not queued:
            return None
        said = QueuePlace(state="waiting")
    out = QueuePlace(state=said.state)
    for name, (least, most) in _BOUNDS.items():
        if (name in ("position", "wait") and said.state not in ("full", "waiting")) or (
            name in _WAITING and said.state != "waiting"
        ):
            continue
        n = getattr(said, name)
        if n is not None and least <= n <= most:
            setattr(out, name, n)
    if out.state == "waiting":
        if out.retry is None:
            out.retry = retry_after if retry_after is not None and retry_after >= 1 else RETRY
        if out.keep is None:
            out.keep = 2 * out.retry
        out.priority = said.priority is True
    return out


def may_take(place: QueuePlace | None, waited: float, *, told: bool = False) -> bool:
    """Whether a client may ask for a file's bytes, `waited` seconds after it read `place`, what read_place() gave;
    `told`: the event `turn` came since (L-25.5-2)."""
    return place is None or place.state != "waiting" or told or waited >= (place.retry or RETRY)
