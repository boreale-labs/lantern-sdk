"""A server's companions (SPEC.md § 26): what `LanternApp(companions=…)` asks of the application.

A companion is another server of the same owner, or of someone who runs theirs together with it. This one names it to
its paired devices, and gets an invitation there for each that asks. Which ones there are, who has a place there, and
how the invitation is made (by the companion's administration API, § 5.7, or any way of their own) are the
application's:

    class Mine:
        def companions(self, user: str, device: str) -> Sequence[Companion]: ...    # where this account has a place
        def invite(self, ask: CompanionAsk) -> CompanionCode: ...                   # made there, for ask.user

    app = LanternApp(library, uid=…, name=…, accounts=accounts, companions=Mine())

What the application sees to:

- A companion is there because this server's owner added it, and the companion's agrees; never because another server,
  discovery or a device named it (L-26-1, L-26-2).
- `uid` and `spki` are what the companion itself showed over a connection that was checked (L-26.1-3). When it moves,
  its new address is given once the same uid and the same key answer there (L-26.1-6).
- The invitation is for one device, an hour at most, and opens `ask.scopes` with `ask.rating_cap`, no more (L-26.2-1 to
  L-26.2-3). `companions()` answers from memory: it is asked at each handshake.
- Whoever revokes a device, freezes an account or changes a cap is told that it is to be done there too, or it is done
  for them (L-26.2-9).

LanternApp sees to the rest: who may read the list, a private address named only to a caller of a private network
(L-26.1-5), ten invitations an hour for a device (L-26.2-5), and a code that no cache keeps.
"""

from __future__ import annotations

import logging
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Final, Protocol
from urllib.parse import urlsplit

from lantern._generated.models import Companion, RatingCap
from lantern.companions import COMPANIONS_LIMIT, read_companions
from lantern.grants import is_private
from lantern.server.accounts import parse_time

_LOG = logging.getLogger("lantern")
#: How long an invitation of a companion lives at most (L-26.2-1), and how many a device gets in an hour (L-26.2-5).
LIFETIME: Final = timedelta(hours=1)
PER_HOUR: Final = 10
#: The seconds before a device asks again, when the application does not say.
RETRY: Final = 60


@dataclass(frozen=True, slots=True)
class CompanionAsk:
    """A device that asks for an invitation: `companion` is one that `companions()` gave; `scopes` and `rating_cap`
    are what the invitation opens there, the device's own without `admin`. `device` is its id here (§ 5.7)."""

    companion: Companion
    user: str
    device: str
    device_name: str | None
    scopes: tuple[str, ...]
    rating_cap: RatingCap | None


@dataclass(frozen=True, slots=True)
class CompanionCode:
    """The invitation that the companion made: its code (§ 5.5), and when it expires, an RFC 3339 time."""

    code: str
    expires: str


class CompanionAway(Exception):
    """The companion does not answer, or gives no invitation for now: the device may ask again in `retry_after`
    seconds. The message is for the log, and not told to the device."""

    def __init__(self, message: str = "", *, retry_after: int = RETRY) -> None:
        super().__init__(message)
        self.retry_after = max(1, retry_after)


class CompanionBook(Protocol):
    """An application's companions. Any thread may call it."""

    def companions(self, user: str, device: str) -> Sequence[Companion]:
        """Those where the account `user` has a place (L-26.1-2), in the order advised; `device`, who asks, by its id
        here."""

    def invite(self, ask: CompanionAsk) -> CompanionCode:
        """Has the companion make an invitation for one device; CompanionAway when it does not."""


def named(book: CompanionBook, own_uid: str, user: str, device: str, address: str | None) -> list[Companion]:
    """The companions told to the account `user` at `address` (None: whatever it is): never this server itself, each
    once (L-26.1-1), of the form that a client reads, and an address of a private network only to a caller on one
    (L-26.1-5). A book that fails is logged, and names none: its devices go on with this server."""
    try:
        found = list(book.companions(user, device))
    except Exception:  # noqa: BLE001 - the owner's code: a list that fails never costs the handshake
        _LOG.exception("the companions of an account could not be read")
        return []
    near = address is None or is_private(address)
    out: list[Companion] = []
    for one in found:
        usable = read_companions({"items": [one.to_json()]})
        if not usable or len(usable[0].urls) != len(one.urls):
            _LOG.warning("a companion's uid, name, https origins or key are not of their form: %s", one.uid)
        if not usable or one.uid == own_uid or any(c.uid == one.uid for c in out):
            continue
        urls = [u for u in usable[0].urls if near or not is_private(urlsplit(u).hostname or "")]
        if urls:
            out.append(Companion(uid=one.uid, name=one.name, urls=urls, spki=one.spki))
    return out[:COMPANIONS_LIMIT]


def expires_soon(expires: str) -> bool:
    """Whether an invitation still lives, and for an hour at most (L-26.2-1); a minute is left to the clocks."""
    until, now = parse_time(expires), datetime.now(UTC)
    return until is not None and now < until <= now + LIFETIME + timedelta(minutes=1)


__all__ = ["Companion", "CompanionAsk", "CompanionAway", "CompanionBook", "CompanionCode"]
