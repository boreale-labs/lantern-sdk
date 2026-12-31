"""A server's maintenance, as a client reads it (SPEC.md § 4.4). Test vectors: `vectors/maintenance.json`.

A maintenance is no failure: the app shows the library it keeps, says until when (`end`, no promise) in the server's
own words (`text`, as plain text), and forgets nothing: no token, no pinned key, no queue (L-4.4-15).

    now = client.maintenance                    # None, planned (`active` False) or under way
    if now is not None and now.active:
        banner(now.text, now.end)

LanternClient does the rest: it calls no family that waits before the server said so, reads the handshake again first,
once for all that waits, and takes downloads up where they stopped."""

from __future__ import annotations

import random
import re
from datetime import datetime

from lantern._base import DocumentError, JSONValue
from lantern._generated.models import Maintenance

__all__ = ["RETRY", "RETRY_LIMIT", "TEXT_LIMIT", "event_wait", "family_of", "may_ask", "read_maintenance"]

#: `retry` when a maintenance under way gives none this library reads, in seconds, and the longest one.
RETRY, RETRY_LIMIT = 600, 3600
#: `text`, in bytes, and the families of `open`.
TEXT_LIMIT, OPEN_LIMIT = 512, 32
_TIME = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.\d{1,9})?Z", re.ASCII)
#: The family of a route's first segment below <base>/v1/, where it is not the segment itself.
_FAMILIES = {
    "apps": "library",
    "files": "library",
    "grants": "peers",
    "chunks": "deltas",
    "media": "titles",
    "uploads": "saves",
    "app-backups": "app_backups",
}
_OWN = frozenset(
    [
        "changes",
        "events",
        "sync",
        "titles",
        "homebrew",
        "sections",
        "cheats",
        "saves",
        "telemetry",
        "requests",
        "account",
        "messages",
        "pickups",
        "queue",
        "companions",
        "offline",
        "groups",
        "pairing",
        "admin",
    ]
)


def _moment(text: str | None) -> datetime | None:
    m = _TIME.fullmatch(text) if text is not None else None
    try:
        return datetime.fromisoformat(m[1] + "+00:00") if m is not None else None
    except ValueError:
        return None


def read_maintenance(said: Maintenance | JSONValue, now: datetime) -> Maintenance | None:
    """What a client reads of `maintenance`, `now` by the server's clock: None when it is absent or cannot be read, and
    without the fields that are not of their form, an `end` that is past included (L-4.4-14). One under way always
    has its `open` and its `retry`."""
    if not isinstance(said, Maintenance):
        try:
            said = Maintenance.from_json(said)
        except DocumentError:
            return None
    start, end = _moment(said.start), _moment(said.end)
    if start is None and not said.active:
        return None
    out = Maintenance(active=said.active, start=said.start if start is not None else None)
    if end is not None and end > now and (start is None or end > start):
        out.end = said.end
    if said.text and len(said.text.encode("utf-8", "replace")) <= TEXT_LIMIT:
        out.text = said.text
    if said.active:
        out.open = list(said.open) if said.open is not None and len(said.open) <= OPEN_LIMIT else []
        out.retry = said.retry if said.retry is not None and 1 <= said.retry <= RETRY_LIMIT else RETRY
    return out


def may_ask(maintenance: Maintenance | None, family: str, waited: float) -> bool:
    """Whether a client may call a route of `family`, `waited` seconds after it read `maintenance`, without its user
    asking (L-4.4-16). `maintenance` is what read_maintenance() gave."""
    if maintenance is None or not maintenance.active or family in (maintenance.open or ()):
        return True
    return waited >= (maintenance.retry or RETRY)


def event_wait(spread: JSONValue) -> float:
    """How long to wait, once the event `maintenance` came, before the handshake is read again: drawn at random over
    its `spread` (SPEC.md § 18.2), so that a server's consoles do not all come at once."""
    known = isinstance(spread, int) and not isinstance(spread, bool) and 0 <= spread <= RETRY_LIMIT
    return random.uniform(0, spread if known and isinstance(spread, int) else 60)  # noqa: S311 - no secret


def family_of(route: str, *, waits: bool = False) -> str | None:
    """The family of a route, by its path below <base>/v1/; None for one that no maintenance closes (the handshake, the
    server's icon) or that this library does not know. `waits`: changes asked with `wait`, a long poll."""
    first = route.strip("/").split("/", maxsplit=1)[0]
    if first == "changes" and waits:
        return "events"
    return _FAMILIES.get(first) or (first if first in _OWN else None)
