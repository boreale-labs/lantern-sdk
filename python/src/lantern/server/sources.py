"""The mirrors a server names in a grant's answer (SPEC.md § 19.7): what `LanternApp(sources=…)` calls, and what
it checks of the answer before a client sees it.

    def name_sources(query: SourceQuery) -> list[GrantSource]:
        held = [m for m in my_mirrors if query.sha256 in m.checked]      # L-19.7-2: checked, never supposed
        return spread([m.source(query.sha256) for m in held], query)     # L-19.7-19: not all at the first one

    app = LanternApp(library, uid=…, name=…, grant_seed=…, sources=name_sources)

The server goes on serving every file itself (L-19.7-3): `sources` is a hint.
"""

from __future__ import annotations

import hashlib
import logging
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from urllib.parse import urlsplit

from lantern._base import JSONObject
from lantern._generated.models import GrantSource
from lantern.grants import is_private
from lantern.server.library import Account
from lantern.sources import SOURCES_LIMIT, usable_sources

_LOG = logging.getLogger("lantern")
_BUSY = {"low": 0, "medium": 1, None: 1, "high": 2}


@dataclass(frozen=True, slots=True)
class SourceQuery:
    """Who asks for which file: `address` is the caller's network address, as the server sees it."""

    sha256: str
    size: int
    platform: str | None
    address: str
    account: Account


SourceNamer = Callable[[SourceQuery], Iterable[GrantSource]]


def spread(sources: Sequence[GrantSource], query: SourceQuery) -> list[GrantSource]:
    """Mirrors that would do as well for this caller, the least busy first and those as busy in an order that
    differs from one caller, and one file, to the next (L-19.7-19): a thousand devices that ask at once do not
    all go to the same one, and a device that asks again goes back to its own."""

    def rank(source: GrantSource) -> tuple[int, bytes]:
        mixed = "\n".join((query.address, query.sha256, source.url))
        return _BUSY.get(source.load, 1), hashlib.sha256(mixed.encode()).digest()

    return sorted(sources, key=rank)


def answer_sources(namer: SourceNamer, query: SourceQuery) -> list[JSONObject]:
    """The `sources` of a grant's answer: those `namer` gives that a client may use (an address of § 19.2's form,
    L-19.7-1; an `spki` that is one), a private address for a caller of a private network alone (L-19.7-4), 8 at
    most. A mirror is a hint: a `namer` that raises is logged, and the grant goes without any."""
    try:
        named = [s.to_json() for s in namer(query)]
    except Exception:  # noqa: BLE001 - the owner's code: a hint that fails never costs the grant
        _LOG.exception("the sources of a grant could not be named")
        return []
    near = is_private(query.address)
    out: list[JSONObject] = []
    for source in named:
        found = usable_sources([source])
        if not found:
            _LOG.warning("a mirror whose address or spki is not one is not named: %s", source.get("url"))
        elif near or not is_private(urlsplit(str(found[0]["url"])).hostname or ""):
            out += found
    return out[:SOURCES_LIMIT]


__all__ = ["SourceNamer", "SourceQuery", "answer_sources", "spread"]
