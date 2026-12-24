"""What a server says of the files it sends slower than it could (SPEC.md § 6.7): what `LanternApp(pace=…)` calls.

    def pace(query: PaceQuery) -> Pace | None:
        if (limit := limits.of(query.account)) is not None and limits.reached(limit):   # L-6.7-2: true, or nothing
            return Pace("limited", "account", limit.seconds_left)
        return Pace("busy") if downloads.many() else None

    app = LanternApp(library, uid=…, name=…, pace=pace)

It says, and slows nothing: holding the bytes back is the application's, around the answer's body. An application that
would rather have the client come back later raises ProblemError(429, "slow_down", headers={"Retry-After": "30"}) there:
a client waits, and does not count it as a failure (Annex B.2). Slowing the bytes and keeping some coming is better
(L-6.7-5).
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass

from lantern.server.http import ProblemError
from lantern.server.library import Account
from lantern.transfers import Pace

_LOG = logging.getLogger("lantern")


@dataclass(frozen=True, slots=True)
class PaceQuery:
    """Who is about to get which file: `address` is the caller's network address, as the server sees it."""

    sha256: str
    size: int
    address: str
    account: Account


Pacer = Callable[[PaceQuery], Pace | None]


def pace_header(pacer: Pacer, query: PaceQuery, *, known: bool) -> str | None:
    """The Lantern-Pace of a file's answer, None for none. Whose limit it is is told only to a caller who is `known`,
    by a token (L-6.7-3). A pace is a hint: one that fails is logged, and the file goes without."""
    try:
        pace = pacer(query)
        if pace is None:
            return None
        return (pace if known else pace.told_to_anyone()).header()
    except ProblemError:
        raise
    except Exception:  # noqa: BLE001 - the owner's code: a hint that fails never costs the file
        _LOG.exception("the pace of a file could not be told")
        return None


__all__ = ["Pace", "PaceQuery", "Pacer", "pace_header"]
